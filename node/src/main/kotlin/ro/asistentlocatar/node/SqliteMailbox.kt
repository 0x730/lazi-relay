package ro.asistentlocatar.node

import app.cash.sqldelight.db.QueryResult
import app.cash.sqldelight.db.SqlDriver
import app.cash.sqldelight.driver.jdbc.sqlite.JdbcSqliteDriver
import ro.asistentlocatar.artifacts.SealedFrame
import ro.asistentlocatar.artifacts.RelayEnrollment
import ro.asistentlocatar.signing.DidKey
import ro.asistentlocatar.core.comms.CustodyAssertion
import ro.asistentlocatar.node.db.MailboxDatabase
import java.io.File
import java.security.MessageDigest

/**
 * The mailbox a deploy can survive, and a claim a client can check.
 *
 * Blind columns, atomic idempotency + quota + blind-admission claim in one
 * SQLite transaction, strictly read-only `GET` with `ETag` and `?since=`, and
 * periodic expiry sweep + WAL checkpoint (`relay-hardening-contract.md`).
 *
 * The order is the promise: **commit, then sign**.
 */
public class SqliteMailbox(
    private val now: () -> Long,
    private val driver: SqlDriver,
    private val signer: CustodySigner,
    private val retentionSeconds: Long = 30L * 24 * 60 * 60,
    private val maxEntryBytes: Int = MAX_ENTRY_BYTES,
    private val maxEntriesPerMailbox: Int = MAX_ENTRIES_PER_MAILBOX,
    private val maxEntriesTotal: Int = MAX_ENTRIES_TOTAL,
    private val maxBytesPerMailbox: Long = 4L * 1024 * 1024,
    private val maxBytesTotal: Long = MAX_BYTES_TOTAL,
    private val maxEntriesPerPendingMailbox: Int = minOf(MAX_ENTRIES_PER_PENDING_MAILBOX, maxEntriesPerMailbox),
    private val maxBytesPerPendingMailbox: Long = minOf(MAX_BYTES_PER_PENDING_MAILBOX, maxBytesPerMailbox),
    /** A protected route's own figures, never above the store's (relay-hardening-contract, trial step for 0.13). */
    private val maxEntriesPerRoute: Int = minOf(MAX_ENTRIES_PER_ROUTE, maxEntriesTotal),
    private val maxBytesPerRoute: Long = minOf(MAX_BYTES_PER_ROUTE, maxBytesTotal),
    /** Everything that is not a route entry, legacy and pending mailboxes together; never the routes' raise. */
    private val maxEntriesOutsideRoutes: Int = minOf(MAX_ENTRIES_OUTSIDE_ROUTES, maxEntriesTotal),
    private val maxBytesOutsideRoutes: Long = minOf(MAX_BYTES_OUTSIDE_ROUTES, maxBytesTotal),
    /** Isolated capacity for legacy module mailboxes (`relay-hardening-contract.md` §4 item 4, card 0219). */
    private val maxEntriesPerModuleMailbox: Int = maxEntriesPerMailbox,
    private val maxBytesPerModuleMailbox: Long = maxBytesPerMailbox,
    private val maxEntriesModuleMailboxesTotal: Int = minOf(MAX_ENTRIES_MODULE_MAILBOXES_TOTAL, maxEntriesTotal),
    private val maxBytesModuleMailboxesTotal: Long = minOf(MAX_BYTES_MODULE_MAILBOXES_TOTAL, maxBytesTotal),
    /** Isolated capacity for protected building module routes (`relay-hardening-contract.md` §4 item 4, card 0219). */
    private val maxEntriesPerModuleRoute: Int = minOf(MAX_ENTRIES_PER_MODULE_ROUTE, maxEntriesTotal),
    private val maxBytesPerModuleRoute: Long = minOf(MAX_BYTES_PER_MODULE_ROUTE, maxBytesTotal),
    private val maxEntriesModuleRoutesTotal: Int = minOf(MAX_ENTRIES_MODULE_ROUTES_TOTAL, maxEntriesTotal),
    private val maxBytesModuleRoutesTotal: Long = minOf(MAX_BYTES_MODULE_ROUTES_TOTAL, maxBytesTotal),
) : MailboxStore, AutoCloseable {

    private val operation = ro.asistentlocatar.core.port.MailboxProtocol.OPERATION_ID
    private val queries = MailboxDatabase(driver).mailboxQueries
    private val lock = Any()

    init {
        require(retentionSeconds > 0 && maxEntryBytes in 1..1_048_576)
        require(maxEntriesPerMailbox in 1..4_096 && maxEntriesTotal >= maxEntriesPerMailbox)
        require(maxBytesPerMailbox >= maxEntryBytes && maxBytesTotal >= maxBytesPerMailbox)
        require(maxEntriesPerPendingMailbox in 1..maxEntriesPerMailbox)
        require(maxBytesPerPendingMailbox in 1L..maxBytesPerMailbox)
        require(maxEntriesPerRoute in 1..maxEntriesTotal)
        require(maxBytesPerRoute in maxEntryBytes.toLong()..maxBytesTotal) {
            "maxBytesPerRoute must hold one maximum entry ($maxEntryBytes bytes) and no more than the store ($maxBytesTotal bytes); got $maxBytesPerRoute"
        }
        require(maxEntriesOutsideRoutes in 1..maxEntriesTotal) {
            "maxEntriesOutsideRoutes must be from 1 to the store's $maxEntriesTotal entries; got $maxEntriesOutsideRoutes"
        }
        require(maxBytesOutsideRoutes in maxEntryBytes.toLong()..maxBytesTotal) {
            "maxBytesOutsideRoutes must hold one maximum entry ($maxEntryBytes bytes) and no more than the store ($maxBytesTotal bytes); got $maxBytesOutsideRoutes"
        }
        require(maxEntriesPerModuleMailbox in 1..maxEntriesTotal)
        require(maxBytesPerModuleMailbox in maxEntryBytes.toLong()..maxBytesTotal)
        require(maxEntriesModuleMailboxesTotal in 1..maxEntriesTotal)
        require(maxBytesModuleMailboxesTotal in maxEntryBytes.toLong()..maxBytesTotal)
        require(maxEntriesPerModuleRoute in 1..maxEntriesTotal)
        require(maxBytesPerModuleRoute in maxEntryBytes.toLong()..maxBytesTotal)
        require(maxEntriesModuleRoutesTotal in 1..maxEntriesTotal)
        require(maxBytesModuleRoutesTotal in maxEntryBytes.toLong()..maxBytesTotal)
        queries.transaction {
            queries.initServiceState()
            queries.bumpTerm()
        }
    }

    /**
     * No entry held is larger: every write is checked against [maxEntryBytes], and one written
     * before under a larger figure is found when the store opens. A count times this bound is
     * then never less than the bytes the count's entries hold.
     */
    private val entryBound: Long = maxOf(maxEntryBytes.toLong(), queries.largestEntry().executeAsOne())

    public val serviceDid: String get() = signer.serviceDid

    override fun publish(mailboxId: String, operationId: String, bytes: ByteArray): PublishResult =
        publishWithPolicy(
            mailboxId = mailboxId,
            operationId = operationId,
            bytes = bytes,
            requireRegistration = false,
            maxBytesPerCommunity = null,
            admissionClaim = null,
        )

    /**
     * Single-transaction publish enforcing idempotency, registration gate,
     * main/pending/community/global quotas, and atomic blind-admission spending
     * (`relay-hardening-contract.md` §2 & §4).
     */
    public fun publishWithPolicy(
        mailboxId: String,
        operationId: String,
        bytes: ByteArray,
        requireRegistration: Boolean = false,
        maxBytesPerCommunity: Long? = null,
        admissionClaim: AdmissionClaim? = null,
    ): PublishResult = publishInternal(mailboxId, operationId, bytes, requireRegistration, maxBytesPerCommunity, admissionClaim, null)

    /** [admit] charges the route's allowance, called only once the writer has authenticated on this route. */
    internal fun publishFromDevice(
        mailboxId: String, operationId: String, bytes: ByteArray, proof: DeviceWrite,
        admit: (String) -> Boolean = { true },
    ): PublishResult = publishInternal(mailboxId, operationId, bytes, false, null, null, proof, admit)

    private fun publishInternal(
        mailboxId: String, operationId: String, bytes: ByteArray, requireRegistration: Boolean,
        maxBytesPerCommunity: Long?, admissionClaim: AdmissionClaim?, proof: DeviceWrite?,
        admit: (String) -> Boolean = { true },
    ): PublishResult = synchronized(lock) {
        if (!MailboxId.isValid(mailboxId)) return PublishResult.Refused(MailboxRejection.MALFORMED_ID)
        if (!operation.matches(operationId)) return PublishResult.Refused(MailboxRejection.MALFORMED_OPERATION)
        if (bytes.isEmpty()) return PublishResult.Refused(MailboxRejection.EMPTY)
        if (bytes.size > maxEntryBytes) return PublishResult.Refused(MailboxRejection.TOO_LARGE)
        if (!SealedFrame.isSealed(bytes)) return PublishResult.Refused(MailboxRejection.MALFORMED_ENVELOPE)
        val digest = digest(bytes)

        val committed = queries.transactionWithResult {
            val received = now()
            val primaryDeviceRoute = queries.selectDeviceRoute(mailboxId).executeAsOneOrNull()
            val moduleDeviceRoute = if (primaryDeviceRoute == null) {
                queries.selectDeviceModuleRoute(mailboxId).executeAsOneOrNull()
            } else {
                null
            }
            val deviceRoute = primaryDeviceRoute ?: moduleDeviceRoute?.let {
                queries.selectDeviceRoute(it.parent_route).executeAsOneOrNull()
            }
            val isModuleRoute = moduleDeviceRoute != null
            if (proof == null) {
                if (deviceRoute != null) return@transactionWithResult Rejected(MailboxRejection.UNREGISTERED)
            } else {
                // The credential first, so that no unauthenticated write can tell a route from none.
                val writer = queries.selectDeviceWriter(proof.keyId).executeAsOneOrNull()
                if (writer == null || !proof.verifies(writer.writer_did) ||
                    proof.created >= proof.expires || proof.expires - proof.created > 300 ||
                    proof.created > received + 30 || received >= proof.expires
                ) return@transactionWithResult Rejected(MailboxRejection.DEVICE_AUTHORITY)
                // A route that does not exist here is refused as a credential that does not verify:
                // 401, never 403 (relay-device-write-v1 rule 5).
                if (deviceRoute == null || deviceRoute.origin != proof.origin || deviceRoute.service_did != serviceDid) {
                    return@transactionWithResult Rejected(MailboxRejection.DEVICE_AUTHORITY)
                }
                // Building-scoped writer authority: an enrolled writer may publish to its building's
                // primary route and to its building's registered module routes, never to another building.
                if (writer.route != deviceRoute.route) return@transactionWithResult Rejected(MailboxRejection.UNREGISTERED)
                // Counted only now, against the target route's own bucket so module traffic never spends
                // the primary route's allowance.
                if (!admit(mailboxId)) return@transactionWithResult Rejected(MailboxRejection.RATE_LIMITED)
            }
            if (!advanceClock(received)) return@transactionWithResult Rejected(MailboxRejection.CLOCK_UNAVAILABLE)
            queries.deleteExpired(received)

            // 1. Idempotency FIRST — retries return 200 without burning any permit;
            //    contradictory retries return 409 without burning any permit.
            val existing = queries.selectByOperation(mailboxId, operationId).executeAsOneOrNull()
            if (existing != null) {
                return@transactionWithResult if (existing.ciphertext_digest == digest) {
                    Held(existing.term, existing.log_position, existing.received_at, existing.expires_at, true)
                } else {
                    Rejected(MailboxRejection.DIGEST_CONFLICT)
                }
            }

            if (proof != null) {
                val start = DeviceWrite.attemptStart(operationId)
                    ?: return@transactionWithResult Rejected(MailboxRejection.MALFORMED_OPERATION)
                val nowMs = received * 1000
                if (start > nowMs + 30_000) return@transactionWithResult Rejected(MailboxRejection.MALFORMED_OPERATION)
                if (nowMs >= start + 604_800_000) return@transactionWithResult Rejected(MailboxRejection.EXPIRED_ATTEMPT)
            }

            // 2. Registration gate & mailbox/route class.
            val community = queries.selectCommunityForMailbox(mailboxId).executeAsOneOrNull()
            if (requireRegistration && community == null) {
                return@transactionWithResult Rejected(MailboxRejection.UNREGISTERED)
            }
            val isPending = community != null && community.pending_mailbox_id == mailboxId
            val isModuleMailbox = deviceRoute == null && !isPending &&
                queries.selectModuleMailboxOwner(mailboxId).executeAsOneOrNull() != null
            val mailboxEntryCap = when {
                isModuleRoute -> maxEntriesPerModuleRoute
                deviceRoute != null -> maxEntriesPerRoute
                isPending -> maxEntriesPerPendingMailbox
                isModuleMailbox -> maxEntriesPerModuleMailbox
                else -> maxEntriesPerMailbox
            }
            val mailboxByteCap = when {
                isModuleRoute -> maxBytesPerModuleRoute
                deviceRoute != null -> maxBytesPerRoute
                isPending -> maxBytesPerPendingMailbox
                isModuleMailbox -> maxBytesPerModuleMailbox
                else -> maxBytesPerMailbox
            }

            // 3. Quotas BEFORE claiming any blind-admission permit (507 never burns a permit).
            val inMailbox = queries.countMailbox(mailboxId).executeAsOne()
            if (inMailbox >= mailboxEntryCap) {
                return@transactionWithResult Rejected(MailboxRejection.MAILBOX_FULL)
            }
            val inStore = queries.countAll().executeAsOne()
            if (inStore >= maxEntriesTotal) {
                return@transactionWithResult Rejected(MailboxRejection.STORE_FULL)
            }
            if (isModuleRoute) {
                val modRouteEntries = queries.countDeviceModuleRouteEntries().executeAsOne()
                if (modRouteEntries >= maxEntriesModuleRoutesTotal) {
                    return@transactionWithResult Rejected(MailboxRejection.STORE_FULL)
                }
                if (!countProvesRoom(modRouteEntries, bytes.size, maxBytesModuleRoutesTotal) &&
                    queries.bytesInDeviceModuleRoutes().executeAsOne() + bytes.size > maxBytesModuleRoutesTotal
                ) {
                    return@transactionWithResult Rejected(MailboxRejection.STORE_BYTES_FULL)
                }
            }
            if (isModuleMailbox) {
                val modMailboxEntries = queries.countAllModuleMailboxEntries().executeAsOne()
                if (modMailboxEntries >= maxEntriesModuleMailboxesTotal) {
                    return@transactionWithResult Rejected(MailboxRejection.STORE_FULL)
                }
                if (!countProvesRoom(modMailboxEntries, bytes.size, maxBytesModuleMailboxesTotal) &&
                    queries.bytesAllModuleMailboxes().executeAsOne() + bytes.size > maxBytesModuleMailboxesTotal
                ) {
                    return@transactionWithResult Rejected(MailboxRejection.STORE_BYTES_FULL)
                }
            }
            // Essential legacy and pending mailboxes keep the store's old figures, isolated from
            // registered module mailboxes and protected routes so neither can starve essential writes.
            val hasModuleMailboxes = queries.countRegisteredModuleMailboxes().executeAsOne() > 0L
            val essentialOutsideRoutes = when {
                deviceRoute != null || isModuleMailbox -> null
                inStore < maxEntriesOutsideRoutes -> inStore
                else -> {
                    val nonRoute = inStore - queries.countRouteEntries().executeAsOne()
                    if (hasModuleMailboxes) nonRoute - queries.countAllModuleMailboxEntries().executeAsOne() else nonRoute
                }
            }
            if (essentialOutsideRoutes != null && essentialOutsideRoutes >= maxEntriesOutsideRoutes) {
                return@transactionWithResult Rejected(MailboxRejection.STORE_FULL)
            }
            // A byte sum is a scan; it runs only once the entry count cannot prove there is room.
            if (!countProvesRoom(inMailbox, bytes.size, mailboxByteCap) &&
                queries.bytesInMailbox(mailboxId).executeAsOne() + bytes.size > mailboxByteCap
            ) {
                return@transactionWithResult Rejected(MailboxRejection.MAILBOX_BYTES_FULL)
            }
            // Module mailboxes have their own isolated capacity and never spend essential community bytes.
            if (community != null && maxBytesPerCommunity != null && !isModuleMailbox && !isModuleRoute) {
                val usedInCommunity = queries.bytesInCommunity(community.community_id, received).executeAsOne()
                if (usedInCommunity + bytes.size > maxBytesPerCommunity) {
                    return@transactionWithResult Rejected(MailboxRejection.MAILBOX_BYTES_FULL)
                }
            }
            if (essentialOutsideRoutes != null && !countProvesRoom(essentialOutsideRoutes, bytes.size, maxBytesOutsideRoutes)) {
                val outsideBytes = queries.bytesOutsideRoutes().executeAsOne()
                val essentialBytes = if (hasModuleMailboxes) {
                    outsideBytes - queries.bytesAllModuleMailboxes().executeAsOne()
                } else {
                    outsideBytes
                }
                if (essentialBytes + bytes.size > maxBytesOutsideRoutes) {
                    return@transactionWithResult Rejected(MailboxRejection.STORE_BYTES_FULL)
                }
            }
            if (!countProvesRoom(inStore, bytes.size, maxBytesTotal) &&
                queries.bytesTotal().executeAsOne() + bytes.size > maxBytesTotal
            ) {
                return@transactionWithResult Rejected(MailboxRejection.STORE_BYTES_FULL)
            }

            // 4. Atomic blind-admission claim inside this exact SQLite transaction.
            val requiresAdmission = community != null &&
                community.admission_modulus != null &&
                community.admission_exponent != null &&
                !isPending &&
                deviceRoute == null
            if (requiresAdmission && admissionClaim == null) {
                return@transactionWithResult Rejected(MailboxRejection.ADMISSION_REQUIRED)
            }
            if (admissionClaim != null) {
                queries.forgetOldAdmissions(admissionClaim.oldestEpoch)
                if (queries.selectAdmission(admissionClaim.communityId, admissionClaim.messageDigest)
                        .executeAsOneOrNull() != null
                ) {
                    return@transactionWithResult Rejected(MailboxRejection.ADMISSION_SPENT)
                }
                queries.rememberAdmission(
                    admissionClaim.communityId,
                    admissionClaim.epoch,
                    admissionClaim.messageDigest,
                )
            }

            // 5. Commit entry and advance strictly monotonic position.
            val state = queries.selectServiceState().executeAsOne()
            val expires = received + retentionSeconds
            when {
                primaryDeviceRoute != null -> {
                    val position = Math.addExact(primaryDeviceRoute.feed_head, 1)
                    queries.insertDeviceEntry(
                        mailboxId, operationId, bytes.copyOf(), digest, state.term, state.next_position, received, expires, position,
                    )
                    queries.advanceDeviceFeedHead(position, mailboxId)
                }
                moduleDeviceRoute != null -> {
                    val position = Math.addExact(moduleDeviceRoute.feed_head, 1)
                    queries.insertDeviceEntry(
                        mailboxId, operationId, bytes.copyOf(), digest, state.term, state.next_position, received, expires, position,
                    )
                    queries.advanceDeviceModuleFeedHead(position, mailboxId)
                }
                else -> {
                    queries.insertEntry(
                        mailboxId, operationId, bytes.copyOf(), digest, state.term, state.next_position, received, expires,
                    )
                }
            }
            queries.takePosition()
            Held(state.term, state.next_position, received, expires, false)
        }

        return when (committed) {
            is Rejected -> PublishResult.Refused(committed.reason)
            is Held -> {
                val receipt = signer.sign(
                    CustodyAssertion(
                        serviceDid = signer.serviceDid,
                        term = committed.term,
                        logPosition = committed.position,
                        mailboxId = mailboxId,
                        operationId = operationId,
                        ciphertextDigest = digest,
                        acceptedAtSeconds = committed.received,
                        retentionExpiresAtSeconds = committed.expires,
                    ),
                )
                PublishResult.Accepted(receipt, committed.expires, committed.duplicate)
            }
        }
    }

    /** Strictly read-only live mailbox listing (zero DB writes, card 0205). */
    override fun collect(mailboxId: String): List<MailboxEntry> =
        collectSnapshot(mailboxId, sinceLogPosition = null).entries

    /**
     * Strictly read-only snapshot with deterministic `ETag`, `X-Lazi-Log-Head`,
     * and optional incremental `?since=<logPosition>` filtering.
     */
    override fun collectSnapshot(mailboxId: String, sinceLogPosition: Long?): CollectedMailbox =
        readSnapshot(mailboxId, sinceLogPosition, null)

    override fun collectConditionally(
        mailboxId: String,
        sinceLogPosition: Long?,
        matches: (String) -> Boolean,
    ): CollectedMailbox = readSnapshot(mailboxId, sinceLogPosition, matches)

    private fun readSnapshot(
        mailboxId: String,
        sinceLogPosition: Long?,
        matches: ((String) -> Boolean)?,
    ): CollectedMailbox = synchronized(lock) {
        if (!MailboxId.isValid(mailboxId) || isDeviceRoute(mailboxId)) {
            return CollectedMailbox(emptyList(), EMPTY_ETAG, 0L, matches?.invoke(EMPTY_ETAG) == true)
        }
        val instant = now()
        if (sinceLogPosition == null && matches == null) {
            val rows = queries.selectLiveMailbox(mailboxId, instant).executeAsList()
            if (rows.isEmpty()) return CollectedMailbox(emptyList(), EMPTY_ETAG, 0L)
            val maxTerm = rows.maxOf { it.term }
            val maxPos = rows.maxOf { it.log_position }
            return CollectedMailbox(
                entries = rows.map { MailboxEntry(it.bytes, it.received_at, it.expires_at) },
                etag = "\"t$maxTerm-p$maxPos-c${rows.size}\"",
                logHead = maxPos,
            )
        }
        val head = queries.selectLiveMailboxHead(mailboxId, instant).executeAsOne()
        val version = if (head.entry_count == 0L) {
            "empty"
        } else {
            "t${head.max_term}-p${head.max_log_position}-c${head.entry_count}"
        }
        val suffix = sinceLogPosition?.let { "-s$it" }.orEmpty()
        val etag = "\"$version$suffix\""
        if (matches?.invoke(etag) == true) {
            return CollectedMailbox(emptyList(), etag, head.max_log_position, notModified = true)
        }
        // Positions start at one. With no cursor a conditional miss returns the full live feed.
        val entries = queries.selectLiveMailboxSince(mailboxId, instant, sinceLogPosition ?: 0L).executeAsList()
        CollectedMailbox(
            entries = entries.map { MailboxEntry(it.bytes, it.received_at, it.expires_at) },
            etag = etag,
            logHead = head.max_log_position,
        )
    }

    /** Strictly read-only live entry count. */
    override fun size(): Int = synchronized(lock) {
        queries.countLiveAll(now()).executeAsOne().toInt()
    }

    /** Lightweight read probe for `GET /healthz`. */
    override fun isHealthy(): Boolean = synchronized(lock) {
        runCatching { queries.healthProbe().executeAsOne() == 1L }.getOrDefault(false)
    }

    /**
     * Periodic background maintenance (`relay-hardening-contract.md` §3):
     * deletes expired `mailbox_entry` rows, prunes stale `admission_spent`
     * epochs (`< nowEpoch - 1`), and checkpoints the SQLite WAL.
     */
    public fun sweepExpired(): Unit = synchronized(lock) {
        val instant = now()
        val oldestEpoch = (instant / 86_400) - 1
        queries.transaction {
            if (advanceClock(instant)) {
                queries.deleteExpired(instant)
                queries.forgetOldAdmissions(oldestEpoch)
            }
        }
        runCatching {
            driver.executeQuery(
                identifier = null,
                sql = "PRAGMA wal_checkpoint(TRUNCATE)",
                mapper = { cursor -> QueryResult.Value(cursor.next().value) },
                parameters = 0,
            )
        }
        runCatching {
            driver.execute(null, "PRAGMA optimize", 0)
        }
    }

    // --- the community registry ---------------------------------------------

    /**
     * Atomically verifies neither `mailboxId` nor `pendingMailboxId` belongs to
     * another community across BOTH columns before upserting (`ON CONFLICT(community_id)`).
     * Returns `false` if another community already owns either mailbox.
     */
    public fun registerCommunityAtomic(community: RegisteredCommunity): Boolean = synchronized(lock) {
        queries.transactionWithResult {
            val allRequestedIds = buildList {
                add(community.mailboxId)
                community.pendingMailboxId?.let(::add)
                addAll(community.moduleMailboxIds)
            }
            if (allRequestedIds.any(::isDeviceRouteLocked)) {
                return@transactionWithResult false
            }
            for (candidate in allRequestedIds) {
                val owner = queries.selectCommunityForMailbox(candidate).executeAsOneOrNull()
                if (owner != null && owner.community_id != community.communityId) {
                    return@transactionWithResult false
                }
            }
            val existing = queries.selectCommunity(community.communityId).executeAsOneOrNull()
            if (existing == null) {
                queries.insertCommunity(
                    communityId = community.communityId,
                    issuerDid = community.issuerDid,
                    mailboxId = community.mailboxId,
                    registeredAt = community.registeredAtSeconds,
                    admissionModulus = community.admissionModulus,
                    admissionExponent = community.admissionExponent,
                    pendingMailboxId = community.pendingMailboxId,
                )
            } else {
                queries.updateCommunity(
                    issuerDid = community.issuerDid,
                    mailboxId = community.mailboxId,
                    registeredAt = community.registeredAtSeconds,
                    admissionModulus = community.admissionModulus,
                    admissionExponent = community.admissionExponent,
                    pendingMailboxId = community.pendingMailboxId,
                    communityId = community.communityId,
                )
            }
            queries.deleteModuleMailboxesForCommunity(community.communityId)
            for (modId in community.moduleMailboxIds) {
                queries.insertModuleMailbox(modId, community.communityId)
            }
            true
        }
    }

    private fun isDeviceRouteLocked(route: String): Boolean =
        queries.selectDeviceRoute(route).executeAsOneOrNull() != null ||
            queries.selectDeviceModuleRoute(route).executeAsOneOrNull() != null

    internal fun isDeviceRoute(route: String): Boolean = synchronized(lock) {
        isDeviceRouteLocked(route)
    }

    internal fun provisionDeviceRoute(
        route: DeviceRoute,
        verifier: String? = null,
        moduleRoutes: List<String> = emptyList(),
    ): Boolean =
        seedDeviceRoute(route, verifier, moduleRoutes).let { it == RouteSeeding.CREATED || it == RouteSeeding.UNCHANGED }

    /**
     * The operator's trusted seeding of one building route (`relay-device-enrollment-v1`)
     * plus optional module routes (`relay-hardening-contract.md` §4 item 4, card 0219).
     * A missing verifier may be added once, for a route migrated before it had one.
     */
    internal fun seedDeviceRoute(
        route: DeviceRoute,
        verifier: String? = null,
        moduleRoutes: List<String> = emptyList(),
    ): RouteSeeding = synchronized(lock) {
        queries.transactionWithResult {
            if (!MailboxId.isValid(route.route) || !route.building.matches(Regex("[A-Za-z0-9_-]{1,128}")) ||
                route.serviceDid != serviceDid || route.issuerDid == serviceDid || DidKey.decodeOrNull(route.issuerDid) == null ||
                !DeviceWrite.validOrigin(route.origin) || verifier != null && !FEED_TOKEN_PATTERN.matches(verifier) ||
                moduleRoutes.size > CommunityRegistry.MAX_MODULE_MAILBOXES
            ) return@transactionWithResult RouteSeeding.INVALID
            val uniqueModules = LinkedHashSet<String>(moduleRoutes.size)
            for (mod in moduleRoutes) {
                if (!MailboxId.isValid(mod) || mod == route.route || !uniqueModules.add(mod)) {
                    return@transactionWithResult RouteSeeding.INVALID
                }
            }
            if (verifier != null && queries.selectDeviceRouteByVerifier(verifier).executeAsOneOrNull()
                    ?.let { it != route.route } == true
            ) return@transactionWithResult RouteSeeding.CONFLICT
            val existing = queries.selectDeviceRoute(route.route).executeAsOneOrNull()
            if (existing != null) {
                if (existing.building != route.building || existing.issuer_did != route.issuerDid ||
                    existing.origin != route.origin || existing.service_did != route.serviceDid
                ) return@transactionWithResult RouteSeeding.CONFLICT
                val writeVerifier = if (verifier != null && verifier != existing.read_verifier) {
                    if (existing.read_verifier != null) return@transactionWithResult RouteSeeding.CONFLICT
                    true
                } else {
                    false
                }
                val toAdd = if (uniqueModules.isNotEmpty()) {
                    val currentModules = queries.selectDeviceModuleRoutesForParent(route.route).executeAsList().toSet()
                    val pending = uniqueModules.filterNot { it in currentModules }
                    if (currentModules.size + pending.size > CommunityRegistry.MAX_MODULE_MAILBOXES) {
                        return@transactionWithResult RouteSeeding.CONFLICT
                    }
                    for (mod in pending) {
                        if (isDeviceRouteLocked(mod) ||
                            queries.selectCommunityForMailbox(mod).executeAsOneOrNull() != null ||
                            queries.countMailbox(mod).executeAsOne() != 0L
                        ) return@transactionWithResult RouteSeeding.CONFLICT
                    }
                    pending
                } else {
                    emptyList()
                }
                var changed = false
                if (writeVerifier) {
                    queries.setDeviceReadVerifier(verifier, route.route)
                    changed = true
                }
                for (mod in toAdd) {
                    queries.insertDeviceModuleRoute(mod, route.route)
                    changed = true
                }
                return@transactionWithResult if (changed) RouteSeeding.CREATED else RouteSeeding.UNCHANGED
            }
            if (queries.selectDeviceBuilding(route.building).executeAsOneOrNull() != null ||
                queries.selectDeviceModuleRoute(route.route).executeAsOneOrNull() != null ||
                queries.selectCommunityForMailbox(route.route).executeAsOneOrNull() != null ||
                queries.countMailbox(route.route).executeAsOne() != 0L
            ) return@transactionWithResult RouteSeeding.CONFLICT
            for (mod in uniqueModules) {
                if (isDeviceRouteLocked(mod) ||
                    queries.selectCommunityForMailbox(mod).executeAsOneOrNull() != null ||
                    queries.countMailbox(mod).executeAsOne() != 0L
                ) return@transactionWithResult RouteSeeding.CONFLICT
            }
            val time = now()
            if (!advanceClock(time)) return@transactionWithResult RouteSeeding.CLOCK_UNAVAILABLE
            queries.advanceDeviceClock(time)
            queries.insertDeviceRoute(route.route, route.building, route.issuerDid, route.origin, route.serviceDid, verifier)
            for (mod in uniqueModules) {
                queries.insertDeviceModuleRoute(mod, route.route)
            }
            RouteSeeding.CREATED
        }
    }

    /** [admit] charges the route's allowance, called only once the read token has verified. */
    internal fun readDeviceFeed(
        route: String, origin: String, token: String, cursor: FeedCursor?, validators: Set<String>,
        admit: (String) -> Boolean = { true },
    ): DeviceFeed = synchronized(lock) {
        val primary = queries.selectDeviceRoute(route).executeAsOneOrNull()
        val module = if (primary == null) queries.selectDeviceModuleRoute(route).executeAsOneOrNull() else null
        val scope = primary ?: module?.let { queries.selectDeviceRoute(it.parent_route).executeAsOneOrNull() }
            ?: return DeviceFeed.Unauthorized
        val verifier = scope.read_verifier ?: return DeviceFeed.Unauthorized
        if (scope.origin != origin || scope.service_did != serviceDid ||
            !FEED_TOKEN_PATTERN.matches(token) ||
            !MessageDigest.isEqual(readVerifier(token).encodeToByteArray(), verifier.encodeToByteArray())
        ) return DeviceFeed.Unauthorized
        if (!admit(route)) return DeviceFeed.Limited

        val instant = now()
        val clock = queries.selectDeviceClock().executeAsOneOrNull() ?: return DeviceFeed.Unavailable
        if (instant < clock) return DeviceFeed.Unavailable
        val generation = module?.feed_generation ?: scope.feed_generation
        val after = cursor?.position ?: 0L
        val head = module?.feed_head ?: scope.feed_head
        val priorCoverageUnknown = module?.prior_coverage_unknown ?: scope.prior_coverage_unknown
        if (cursor != null && (cursor.generation != generation || after > head)) return DeviceFeed.Changed
        val lastExpiry = queries.deviceLatestExpiry(route, instant).executeAsOne().latest_expiry
        if (lastExpiry != null && lastExpiry > clock) queries.advanceDeviceClock(lastExpiry)
        val firstLive = if (after < head) {
            queries.firstDevicePosition(route, after, instant).executeAsOneOrNull()
        } else {
            null
        }
        // Positions are never reused, even after expiry or deletion. A missing row can
        // be an interior gap after migration from retention values that were not uniform.
        val resume = firstLive?.minus(1) ?: head
        if (after < resume || cursor == null && priorCoverageUnknown != 0L) {
            return DeviceFeed.Gap(FeedCursor(generation, resume))
        }

        val nextExpiry = queries.deviceNextExpiry(route, instant).executeAsOne().next_expiry ?: 0L
        val etag = "\"f-$generation-$after-$head-$nextExpiry\""
        if (etag in validators) return DeviceFeed.Unchanged(etag)
        var through = after
        var encodedBytes = 4L
        if (after < head) {
            val lengths = queries.devicePageLengths(route, after, instant, FEED_MAX_FRAMES.toLong()).executeAsList()
            for ((position, size) in lengths) {
                if (position != through + 1 || encodedBytes + 4 + size > FEED_MAX_BYTES) break
                through = position
                encodedBytes += 4 + size
            }
            if (through == after) return DeviceFeed.Unavailable
        }
        val frames = if (after == through) emptyList() else queries.devicePageBytes(route, after, through).executeAsList()
        check(frames.size.toLong() == through - after && frames.sumOf { 4L + it.size } + 4L == encodedBytes)
        DeviceFeed.Page(frames, FeedCursor(generation, through), through < head, etag)
    }

    /** [admit] charges the route's allowance, called only once the issuer's signature has verified. */
    internal fun registerDeviceWriter(
        fields: Map<String, String>, issuerJws: String, origin: String, admit: (String) -> Boolean = { true },
    ): Int = synchronized(lock) {
        queries.transactionWithResult {
            // A route that does not exist here answers as a signature that does not verify: 401, never 403.
            val route = queries.selectDeviceRoute(fields.getValue("route")).executeAsOneOrNull()
            if (route == null || route.origin != origin || route.service_did != serviceDid ||
                !RelayEnrollment.verifies(fields, issuerJws, route.issuer_did)
            ) return@transactionWithResult 401
            if (!admit(route.route)) return@transactionWithResult 429
            if (route.building != fields["building"] || route.origin != fields["origin"] ||
                route.service_did != fields["service"]
            ) return@transactionWithResult 403
            val time = now()
            if (!advanceClock(time)) return@transactionWithResult 503
            val keyId = fields.getValue("keyId")
            val writer = fields.getValue("writer")
            if (writer == route.issuer_did || writer == serviceDid) return@transactionWithResult 403
            val existing = queries.selectDeviceWriter(keyId).executeAsOneOrNull()
            if (existing != null) {
                return@transactionWithResult if (existing.route == route.route && existing.writer_did == writer) 200 else 409
            }
            val expires = fields.getValue("expires").toLong()
            if (expires <= time) return@transactionWithResult 410
            if (expires > time + 86_400) return@transactionWithResult 400
            if (queries.selectDeviceWriterKey(writer).executeAsOneOrNull() != null) return@transactionWithResult 409
            if (queries.countDeviceWriters(route.route).executeAsOne() >= 400L) return@transactionWithResult 507
            queries.insertDeviceWriter(keyId, route.route, writer)
            201
        }
    }

    /**
     * [count] entries of at most [entryBound] bytes each, and [size] more, cannot pass [figure]:
     * the byte sum could only agree, so it need not run.
     */
    private fun countProvesRoom(count: Long, size: Int, figure: Long): Boolean = count * entryBound + size <= figure

    /** Called under the store lock inside the same transaction as expiry or registration. */
    private fun advanceClock(time: Long): Boolean {
        val observed = queries.selectDeviceClock().executeAsOneOrNull() ?: return true
        if (time < observed) return false
        if (time > observed) queries.advanceDeviceClock(time)
        return true
    }

    public fun registerCommunity(community: RegisteredCommunity): Unit {
        registerCommunityAtomic(community)
    }

    public fun community(communityId: String): RegisteredCommunity? = synchronized(lock) {
        queries.selectCommunity(communityId).executeAsOneOrNull()?.toDomain()
    }

    public fun communityForMailbox(mailboxId: String): RegisteredCommunity? = synchronized(lock) {
        queries.selectCommunityForMailbox(mailboxId).executeAsOneOrNull()?.toDomain()
    }

    public fun allCommunities(): List<RegisteredCommunity> = synchronized(lock) {
        queries.selectAllCommunities().executeAsList().map { it.toDomain() }
    }

    public fun bytesInCommunity(communityId: String): Long = synchronized(lock) {
        queries.bytesInCommunity(communityId, now()).executeAsOne()
    }

    private fun ro.asistentlocatar.node.db.Community.toDomain(): RegisteredCommunity =
        RegisteredCommunity(
            communityId = community_id,
            issuerDid = issuer_did,
            mailboxId = mailbox_id,
            registeredAtSeconds = registered_at,
            admissionModulus = admission_modulus,
            admissionExponent = admission_exponent,
            pendingMailboxId = pending_mailbox_id,
            moduleMailboxIds = queries.selectModuleMailboxesForCommunity(community_id).executeAsList(),
        )

    public fun nowSeconds(): Long = now()

    public fun claimAdmission(communityId: String, epoch: Long, messageDigest: String, oldestEpoch: Long): Boolean =
        synchronized(lock) {
            queries.transactionWithResult {
                queries.forgetOldAdmissions(oldestEpoch)
                if (queries.selectAdmission(communityId, messageDigest).executeAsOneOrNull() != null) {
                    return@transactionWithResult false
                }
                queries.rememberAdmission(communityId, epoch, messageDigest)
                true
            }
        }

    override fun close(): Unit = driver.close()

    private fun digest(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }

    private sealed interface Committed
    private data class Held(
        val term: Long,
        val position: Long,
        val received: Long,
        val expires: Long,
        val duplicate: Boolean,
    ) : Committed
    private data class Rejected(val reason: MailboxRejection) : Committed

    public companion object {
        /** The largest entry the relay takes, and so the least a route's byte figure may be. */
        public const val MAX_ENTRY_BYTES: Int = 65_596
        public const val MAX_ENTRIES_PER_MAILBOX: Int = 256
        public const val MAX_ENTRIES_PER_PENDING_MAILBOX: Int = 32
        public const val MAX_BYTES_PER_PENDING_MAILBOX: Long = 512L * 1024L

        /** A protected route: one building's month of readings, answers and a vote (card 0244). */
        public const val MAX_ENTRIES_PER_ROUTE: Int = 8_192
        public const val MAX_BYTES_PER_ROUTE: Long = 64L * 1024 * 1024

        /** The whole store. A route's figures may be lowered by configuration, never raised above these. */
        public const val MAX_ENTRIES_TOTAL: Int = 65_536
        public const val MAX_BYTES_TOTAL: Long = 1024L * 1024 * 1024

        /** Legacy and pending mailboxes together keep the store's old figures (review of 6b071b9). */
        public const val MAX_ENTRIES_OUTSIDE_ROUTES: Int = 4_096
        public const val MAX_BYTES_OUTSIDE_ROUTES: Long = 256L * 1024 * 1024

        /** Isolated module capacity caps (`relay-hardening-contract.md` §4 item 4, card 0219). */
        public const val MAX_ENTRIES_MODULE_MAILBOXES_TOTAL: Int = 4_096
        public const val MAX_BYTES_MODULE_MAILBOXES_TOTAL: Long = 64L * 1024 * 1024
        public const val MAX_ENTRIES_PER_MODULE_ROUTE: Int = 2_048
        public const val MAX_BYTES_PER_MODULE_ROUTE: Long = 16L * 1024 * 1024
        public const val MAX_ENTRIES_MODULE_ROUTES_TOTAL: Int = 16_384
        public const val MAX_BYTES_MODULE_ROUTES_TOTAL: Long = 256L * 1024 * 1024
        private const val EMPTY_ETAG: String = "\"empty\""

        public fun open(
            path: File,
            now: () -> Long,
            signer: CustodySigner,
            retentionSeconds: Long = 30L * 24 * 60 * 60,
            maxEntryBytes: Int = MAX_ENTRY_BYTES,
            maxEntriesPerMailbox: Int = MAX_ENTRIES_PER_MAILBOX,
            maxEntriesTotal: Int = MAX_ENTRIES_TOTAL,
            maxBytesPerMailbox: Long = 4L * 1024 * 1024,
            maxBytesTotal: Long = MAX_BYTES_TOTAL,
            maxEntriesPerPendingMailbox: Int = minOf(MAX_ENTRIES_PER_PENDING_MAILBOX, maxEntriesPerMailbox),
            maxBytesPerPendingMailbox: Long = minOf(MAX_BYTES_PER_PENDING_MAILBOX, maxBytesPerMailbox),
            maxEntriesPerRoute: Int = minOf(MAX_ENTRIES_PER_ROUTE, maxEntriesTotal),
            maxBytesPerRoute: Long = minOf(MAX_BYTES_PER_ROUTE, maxBytesTotal),
            maxEntriesOutsideRoutes: Int = minOf(MAX_ENTRIES_OUTSIDE_ROUTES, maxEntriesTotal),
            maxBytesOutsideRoutes: Long = minOf(MAX_BYTES_OUTSIDE_ROUTES, maxBytesTotal),
            maxEntriesPerModuleMailbox: Int = maxEntriesPerMailbox,
            maxBytesPerModuleMailbox: Long = maxBytesPerMailbox,
            maxEntriesModuleMailboxesTotal: Int = minOf(MAX_ENTRIES_MODULE_MAILBOXES_TOTAL, maxEntriesTotal),
            maxBytesModuleMailboxesTotal: Long = minOf(MAX_BYTES_MODULE_MAILBOXES_TOTAL, maxBytesTotal),
            maxEntriesPerModuleRoute: Int = minOf(MAX_ENTRIES_PER_MODULE_ROUTE, maxEntriesTotal),
            maxBytesPerModuleRoute: Long = minOf(MAX_BYTES_PER_MODULE_ROUTE, maxBytesTotal),
            maxEntriesModuleRoutesTotal: Int = minOf(MAX_ENTRIES_MODULE_ROUTES_TOTAL, maxEntriesTotal),
            maxBytesModuleRoutesTotal: Long = minOf(MAX_BYTES_MODULE_ROUTES_TOTAL, maxBytesTotal),
        ): SqliteMailbox {
            path.parentFile?.mkdirs()
            val driver = JdbcSqliteDriver("jdbc:sqlite:${path.absolutePath}")
            driver.execute(null, "PRAGMA journal_mode=WAL", 0)
            val synchronous = pragma(driver, "synchronous")
            check(synchronous == FULL_SYNCHRONOUS) {
                "Store opened with synchronous=$synchronous; a relay that signs custody for bytes " +
                    "it has not fsynced has told the sender something untrue"
            }
            val target = MailboxDatabase.Schema.version
            if (!hasTable(driver, "service_state")) {
                MailboxDatabase(driver).transaction {
                    MailboxDatabase.Schema.create(driver)
                    driver.execute(null, "PRAGMA user_version = $target", 0)
                }
                return SqliteMailbox(
                    now, driver, signer, retentionSeconds, maxEntryBytes, maxEntriesPerMailbox,
                    maxEntriesTotal, maxBytesPerMailbox, maxBytesTotal,
                    maxEntriesPerPendingMailbox, maxBytesPerPendingMailbox, maxEntriesPerRoute, maxBytesPerRoute,
                    maxEntriesOutsideRoutes, maxBytesOutsideRoutes,
                    maxEntriesPerModuleMailbox, maxBytesPerModuleMailbox,
                    maxEntriesModuleMailboxesTotal, maxBytesModuleMailboxesTotal,
                    maxEntriesPerModuleRoute, maxBytesPerModuleRoute,
                    maxEntriesModuleRoutesTotal, maxBytesModuleRoutesTotal,
                )
            }
            val current = userVersion(driver)
            check(current <= target) {
                "Store schema is version $current and this build understands $target; refusing to open it"
            }
            if (current < target) {
                MailboxDatabase(driver).transaction {
                    MailboxDatabase.Schema.migrate(driver, current, target)
                    driver.execute(null, "PRAGMA user_version = $target", 0)
                }
            }
            return SqliteMailbox(
                now, driver, signer, retentionSeconds, maxEntryBytes, maxEntriesPerMailbox,
                maxEntriesTotal, maxBytesPerMailbox, maxBytesTotal,
                maxEntriesPerPendingMailbox, maxBytesPerPendingMailbox, maxEntriesPerRoute, maxBytesPerRoute,
                maxEntriesOutsideRoutes, maxBytesOutsideRoutes,
                maxEntriesPerModuleMailbox, maxBytesPerModuleMailbox,
                maxEntriesModuleMailboxesTotal, maxBytesModuleMailboxesTotal,
                maxEntriesPerModuleRoute, maxBytesPerModuleRoute,
                maxEntriesModuleRoutesTotal, maxBytesModuleRoutesTotal,
            )
        }

        private const val FULL_SYNCHRONOUS = 2L

        private fun pragma(driver: SqlDriver, name: String): Long = driver.executeQuery(
            identifier = null,
            sql = "PRAGMA $name",
            mapper = { cursor -> QueryResult.Value(if (cursor.next().value) cursor.getLong(0) ?: -1L else -1L) },
            parameters = 0,
        ).value

        private fun hasTable(driver: SqlDriver, name: String): Boolean = driver.executeQuery(
            identifier = null,
            sql = "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?",
            mapper = { cursor -> QueryResult.Value(cursor.next().value && (cursor.getLong(0) ?: 0L) > 0L) },
            parameters = 1,
            binders = { bindString(0, name) },
        ).value

        private fun userVersion(driver: SqlDriver): Long = driver.executeQuery(
            identifier = null,
            sql = "PRAGMA user_version",
            mapper = { cursor -> QueryResult.Value(if (cursor.next().value) cursor.getLong(0) ?: 0L else 0L) },
            parameters = 0,
        ).value

        public fun inMemory(
            now: () -> Long,
            signer: CustodySigner,
            retentionSeconds: Long = 30L * 24 * 60 * 60,
            maxEntryBytes: Int = MAX_ENTRY_BYTES,
            maxEntriesPerMailbox: Int = MAX_ENTRIES_PER_MAILBOX,
            maxEntriesTotal: Int = MAX_ENTRIES_TOTAL,
            maxBytesPerMailbox: Long = 4L * 1024 * 1024,
            maxBytesTotal: Long = MAX_BYTES_TOTAL,
            maxEntriesPerPendingMailbox: Int = minOf(MAX_ENTRIES_PER_PENDING_MAILBOX, maxEntriesPerMailbox),
            maxBytesPerPendingMailbox: Long = minOf(MAX_BYTES_PER_PENDING_MAILBOX, maxBytesPerMailbox),
            maxEntriesPerRoute: Int = minOf(MAX_ENTRIES_PER_ROUTE, maxEntriesTotal),
            maxBytesPerRoute: Long = minOf(MAX_BYTES_PER_ROUTE, maxBytesTotal),
            maxEntriesOutsideRoutes: Int = minOf(MAX_ENTRIES_OUTSIDE_ROUTES, maxEntriesTotal),
            maxBytesOutsideRoutes: Long = minOf(MAX_BYTES_OUTSIDE_ROUTES, maxBytesTotal),
            maxEntriesPerModuleMailbox: Int = maxEntriesPerMailbox,
            maxBytesPerModuleMailbox: Long = maxBytesPerMailbox,
            maxEntriesModuleMailboxesTotal: Int = minOf(MAX_ENTRIES_MODULE_MAILBOXES_TOTAL, maxEntriesTotal),
            maxBytesModuleMailboxesTotal: Long = minOf(MAX_BYTES_MODULE_MAILBOXES_TOTAL, maxBytesTotal),
            maxEntriesPerModuleRoute: Int = minOf(MAX_ENTRIES_PER_MODULE_ROUTE, maxEntriesTotal),
            maxBytesPerModuleRoute: Long = minOf(MAX_BYTES_PER_MODULE_ROUTE, maxBytesTotal),
            maxEntriesModuleRoutesTotal: Int = minOf(MAX_ENTRIES_MODULE_ROUTES_TOTAL, maxEntriesTotal),
            maxBytesModuleRoutesTotal: Long = minOf(MAX_BYTES_MODULE_ROUTES_TOTAL, maxBytesTotal),
        ): SqliteMailbox {
            val driver = JdbcSqliteDriver(JdbcSqliteDriver.IN_MEMORY)
            MailboxDatabase.Schema.create(driver)
            return SqliteMailbox(
                now, driver, signer, retentionSeconds, maxEntryBytes, maxEntriesPerMailbox,
                maxEntriesTotal, maxBytesPerMailbox, maxBytesTotal,
                maxEntriesPerPendingMailbox, maxBytesPerPendingMailbox, maxEntriesPerRoute, maxBytesPerRoute,
                maxEntriesOutsideRoutes, maxBytesOutsideRoutes,
                maxEntriesPerModuleMailbox, maxBytesPerModuleMailbox,
                maxEntriesModuleMailboxesTotal, maxBytesModuleMailboxesTotal,
                maxEntriesPerModuleRoute, maxBytesPerModuleRoute,
                maxEntriesModuleRoutesTotal, maxBytesModuleRoutesTotal,
            )
        }
    }
}
