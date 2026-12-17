package ro.asistentlocatar.node

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import ro.asistentlocatar.artifacts.SealedFrame
import ro.asistentlocatar.artifacts.RelayEnrollment
import ro.asistentlocatar.core.port.MailboxProtocol
import java.net.InetSocketAddress
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** The operator's credential header. Never sent by, or accepted from, a publisher. */
private const val OPERATOR_HEADER = "X-Lazi-Operator"
private const val LOG_HEAD_HEADER = "X-Lazi-Log-Head"

// RFC 9110 entity tags may contain commas. A bare wildcard is a separate field form.
private val ENTITY_TAG_IN_LIST = Regex("""(?:^|,)[ \t]*(?:W/)?("[!\x23-\x7e\x80-\xff]*")[ \t]*(?=,|$)""")

private val ROUTE_SEEDING_KEYS = setOf("building", "route", "issuerDid", "readVerifier")
private const val ROUTE_MODULE_KEY = "moduleRoutes"

private val ALLOWED_ADMIN_KEYS = setOf(
    "communityId",
    "issuerDid",
    "mailboxId",
    "pendingMailboxId",
    "admissionModulus",
    "admissionExponent",
)
private const val ADMIN_MODULE_KEY = "moduleMailboxIds"

/**
 * The HTTP surface of the middle (`relay-hardening-contract.md`).
 *
 * - `PUT /m/{mailboxId}`: validates framing & blind admission in memory, then
 *   commits idempotency + quotas + spent-permit claim + row insert atomically.
 * - `GET /m/{mailboxId}`: strictly read-only, returns deterministic `ETag` +
 *   `X-Lazi-Log-Head`, supports `If-None-Match` (`304`) and `?since=<logPosition>`.
 * - `GET /healthz`: lightweight `SELECT 1` liveness probe returning `"ok\n"` with
 *   zero tenant, mailbox, or version secrets.
 * - `POST /admin/communities`: operator-only strict JSON community registration.
 */
public class MailboxService(
    private val mailbox: MailboxStore,
    port: Int = 0,
    private val maxRequestBytes: Int = 65_596,
    private val limiter: RateLimiter? = null,
    workers: Int = 8,
    private val registry: CommunityRegistry? = null,
    private val operatorToken: String? = null,
    private val requireRegistration: Boolean = false,
    bindHost: String = "127.0.0.1",
    /**
     * The external HTTPS origin of the protected device profile (`relay-device-write-v1`).
     * Null keeps `/r/1/` and `/admin/routes` unmounted. TLS terminates in front of a loopback bind.
     */
    private val deviceOrigin: String? = null,
) {
    init {
        require(deviceOrigin == null || (
            mailbox is SqliteMailbox && bindHost == "127.0.0.1" && DeviceWrite.validOrigin(deviceOrigin)
        ))
    }

    private val server: HttpServer = HttpServer.create(InetSocketAddress(bindHost, port), 0)
    private val pool: ExecutorService = Executors.newFixedThreadPool(workers)

    public val boundPort: Int get() = server.address.port

    public fun start() {
        server.executor = pool
        server.createContext("/m/") { exchange ->
            try {
                handle(exchange)
            } catch (_: Exception) {
                respond(exchange, 500, ByteArray(0))
            } finally {
                exchange.close()
            }
        }
        server.createContext("/healthz") { exchange ->
            try {
                handleHealth(exchange)
            } catch (_: Exception) {
                respond(exchange, 503, ByteArray(0))
            } finally {
                exchange.close()
            }
        }
        if (registry != null && !operatorToken.isNullOrEmpty()) {
            server.createContext("/admin/communities") { exchange ->
                try {
                    handleRegistration(exchange, registry, operatorToken)
                } catch (_: Exception) {
                    respond(exchange, 500, ByteArray(0))
                } finally {
                    exchange.close()
                }
            }
        }
        if (deviceOrigin != null && mailbox is SqliteMailbox && !operatorToken.isNullOrEmpty()) {
            server.createContext("/admin/routes") { exchange ->
                try {
                    handleRouteSeeding(exchange, mailbox, deviceOrigin, operatorToken)
                } catch (_: Exception) {
                    respond(exchange, 500, ByteArray(0))
                } finally {
                    exchange.close()
                }
            }
        }
        if (deviceOrigin != null && mailbox is SqliteMailbox) {
            server.createContext("/r/1/") { exchange ->
                try {
                    handleDeviceProfile(exchange, mailbox, deviceOrigin)
                } catch (_: Exception) {
                    respond(exchange, 500, ByteArray(0))
                } finally {
                    exchange.close()
                }
            }
        }
        server.start()
    }

    private fun handleHealth(exchange: HttpExchange) {
        if (exchange.requestURI.path != "/healthz") return respond(exchange, 404, ByteArray(0))
        if (exchange.requestMethod != "GET") return respond(exchange, 405, ByteArray(0))
        if (!mailbox.isHealthy()) return respond(exchange, 503, ByteArray(0))
        exchange.responseHeaders.add("Content-Type", "text/plain; charset=utf-8")
        respond(exchange, 200, "ok\n".encodeToByteArray())
    }

    private fun handleRegistration(exchange: HttpExchange, registry: CommunityRegistry, token: String) {
        // Without the operator token the path does not exist, whatever the method, as for /admin/routes.
        val presented = exchange.requestHeaders.getFirst(OPERATOR_HEADER).orEmpty()
        if (exchange.requestURI.path != "/admin/communities" || !constantTimeEquals(presented, token)) {
            return respond(exchange, 404, ByteArray(0))
        }
        if (exchange.requestMethod != "POST") return respond(exchange, 405, ByteArray(0))

        val body = exchange.requestBody.readNBytes(4_097)
        if (body.size > 4_096) return respond(exchange, 413, ByteArray(0))
        val parsed = parseRegistration(body) ?: return respond(exchange, 400, ByteArray(0))

        val outcome = registry.register(
            communityId = parsed.strings["communityId"].orEmpty(),
            issuerDid = parsed.strings["issuerDid"].orEmpty(),
            mailboxId = parsed.strings["mailboxId"].orEmpty(),
            admissionModulus = parsed.strings["admissionModulus"],
            admissionExponent = parsed.strings["admissionExponent"],
            pendingMailboxId = parsed.strings["pendingMailboxId"],
            moduleMailboxIds = parsed.array,
        )
        when (outcome) {
            is RegistrationResult.Registered -> respond(exchange, 201, ByteArray(0))
            is RegistrationResult.Refused -> respond(
                exchange,
                when (outcome.reason) {
                    RegistrationRejection.MAILBOX_TAKEN -> 409
                    else -> 400
                },
                ByteArray(0),
            )
        }
    }

    /**
     * The operator seeds one building's protected route behind the management boundary
     * (`relay-device-enrollment-v1`), optionally with registered module routes
     * (`relay-hardening-contract.md` §4 item 4, card 0219).
     */
    private fun handleRouteSeeding(exchange: HttpExchange, store: SqliteMailbox, origin: String, token: String) {
        // Without the operator token the path does not exist, whatever the method or query.
        val presented = exchange.requestHeaders.getFirst(OPERATOR_HEADER).orEmpty()
        if (exchange.requestURI.path != "/admin/routes" || !constantTimeEquals(presented, token)) {
            return respond(exchange, 404, ByteArray(0))
        }
        if (exchange.requestMethod != "POST") return respond(exchange, 405, ByteArray(0))
        if (exchange.requestURI.rawQuery != null) return respond(exchange, 400, ByteArray(0))
        val body = exchange.requestBody.readNBytes(4_097)
        if (body.size > 4_096) return respond(exchange, 413, ByteArray(0))
        val parsed = parseStrictAdminObject(body, ROUTE_SEEDING_KEYS, ROUTE_MODULE_KEY)
            ?.takeIf { it.strings.keys == ROUTE_SEEDING_KEYS }
            ?: return respond(exchange, 400, ByteArray(0))
        val route = DeviceRoute(
            parsed.strings.getValue("building"),
            parsed.strings.getValue("route"),
            parsed.strings.getValue("issuerDid"),
            origin,
            store.serviceDid,
        )
        respond(
            exchange,
            store.seedDeviceRoute(route, parsed.strings.getValue("readVerifier"), parsed.array).status,
            ByteArray(0),
        )
    }

    private data class ParsedAdminObject(
        val strings: Map<String, String>,
        val array: List<String>,
    )

    /**
     * Strict admin JSON parser (`relay-hardening-contract.md` §4 items 3–4).
     *
     * Accepts standard JSON whitespace and escaping, rejects duplicate keys,
     * unknown keys, non-string scalars, nested objects, trailing input, and
     * allows exactly one optional string-array key (`moduleMailboxIds` or `moduleRoutes`).
     */
    private fun parseRegistration(body: ByteArray): ParsedAdminObject? {
        val parsed = parseStrictAdminObject(body, ALLOWED_ADMIN_KEYS, ADMIN_MODULE_KEY) ?: return null
        val fields = parsed.strings
        if (!fields.containsKey("communityId") || !fields.containsKey("issuerDid") || !fields.containsKey("mailboxId")) {
            return null
        }
        if (fields.containsKey("admissionModulus") != fields.containsKey("admissionExponent")) return null
        return parsed
    }

    private fun parseStrictAdminObject(
        body: ByteArray,
        allowedStringKeys: Set<String>,
        optionalArrayKey: String,
    ): ParsedAdminObject? {
        val text = try {
            body.decodeToString(throwOnInvalidSequence = true)
        } catch (_: CharacterCodingException) {
            return null
        }
        var pos = 0
        fun skipWs() {
            while (pos < text.length && text[pos] in " \t\r\n") pos++
        }
        fun readString(): String? {
            skipWs()
            if (pos >= text.length || text[pos] != '"') return null
            pos++
            val sb = StringBuilder()
            while (pos < text.length) {
                val c = text[pos++]
                when {
                    c == '"' -> return sb.toString()
                    c.code < 0x20 -> return null
                    c == '\\' -> {
                        if (pos >= text.length) return null
                        when (val esc = text[pos++]) {
                            '"', '\\', '/' -> sb.append(esc)
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > text.length) return null
                                val hex = text.substring(pos, pos + 4)
                                if (!hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
                                val code = hex.toInt(16)
                                sb.append(code.toChar())
                                pos += 4
                            }
                            else -> return null
                        }
                    }
                    else -> sb.append(c)
                }
            }
            return null
        }
        fun readStringArray(): List<String>? {
            skipWs()
            if (pos >= text.length || text[pos] != '[') return null
            pos++
            skipWs()
            val out = mutableListOf<String>()
            if (pos < text.length && text[pos] == ']') {
                pos++
                return out
            }
            while (true) {
                val item = readString() ?: return null
                out.add(item)
                skipWs()
                if (pos >= text.length) return null
                when (text[pos]) {
                    ']' -> {
                        pos++
                        return out
                    }
                    ',' -> pos++
                    else -> return null
                }
            }
        }
        skipWs()
        if (pos >= text.length || text[pos] != '{') return null
        pos++
        skipWs()
        val strings = LinkedHashMap<String, String>()
        var arrayValue: List<String>? = null
        val seenKeys = mutableSetOf<String>()
        if (pos < text.length && text[pos] == '}') {
            pos++
        } else {
            while (true) {
                val key = readString() ?: return null
                if (!seenKeys.add(key)) return null
                skipWs()
                if (pos >= text.length || text[pos] != ':') return null
                pos++
                when (key) {
                    optionalArrayKey -> arrayValue = readStringArray() ?: return null
                    in allowedStringKeys -> strings[key] = readString() ?: return null
                    else -> return null
                }
                skipWs()
                if (pos >= text.length) return null
                when (text[pos]) {
                    '}' -> {
                        pos++
                        break
                    }
                    ',' -> pos++
                    else -> return null
                }
            }
        }
        skipWs()
        if (pos != text.length) return null
        return ParsedAdminObject(strings, arrayValue.orEmpty())
    }

    private fun constantTimeEquals(a: String, b: String): Boolean {
        val left = a.encodeToByteArray()
        val right = b.encodeToByteArray()
        if (left.size != right.size) return false
        var difference = 0
        for (i in left.indices) difference = difference or (left[i].toInt() xor right[i].toInt())
        return difference == 0
    }

    public fun stop() {
        server.stop(0)
        pool.shutdownNow()
        pool.awaitTermination(5, TimeUnit.SECONDS)
    }

    private fun handle(exchange: HttpExchange) {
        val mailboxId = exchange.requestURI.path.removePrefix("/m/")
        if (!MailboxId.isValid(mailboxId)) return respond(exchange, 400, ByteArray(0))
        // A protected route's address is answered before any allowance is touched; the legacy
        // bucket of an address is never the route's (relay-hardening-contract, trial step for 0.13).
        if ((mailbox as? SqliteMailbox)?.isDeviceRoute(mailboxId) == true) return respond(exchange, 404, ByteArray(0))
        if (limiter != null && !limiter.allow(mailboxId)) return respond(exchange, 429, ByteArray(0))
        when (exchange.requestMethod) {
            "PUT" -> handlePut(exchange, mailboxId)
            "GET" -> handleGet(exchange, mailboxId)
            else -> respond(exchange, 405, ByteArray(0))
        }
    }

    private fun handlePut(exchange: HttpExchange, mailboxId: String) {
        val operationId = exchange.requestHeaders.getFirst(MailboxProtocol.OPERATION_HEADER).orEmpty()
        val body = exchange.requestBody.readNBytes(maxRequestBytes + 1)
        if (body.size > maxRequestBytes) return respond(exchange, 413, ByteArray(0))
        if (body.isEmpty()) return respond(exchange, 400, ByteArray(0))
        if (!MailboxProtocol.OPERATION_ID.matches(operationId)) return respond(exchange, 400, ByteArray(0))
        // Pre-transaction framing check: malformed payloads return 422 without
        // touching the database or burning a blind-admission permit.
        if (!SealedFrame.isSealed(body)) return respond(exchange, 422, ByteArray(0))

        val store = mailbox as? SqliteMailbox
        var claim: AdmissionClaim? = null
        if (store != null) {
            val community = registry?.forMailbox(mailboxId) ?: store.communityForMailbox(mailboxId)
            if (requireRegistration && community == null) {
                return respond(exchange, 403, ByteArray(0))
            }
            if (registry != null) {
                when (
                    val checked = verifyAdmission(
                        community = community,
                        mailboxId = mailboxId,
                        header = exchange.requestHeaders.getFirst(MailboxProtocol.ADMISSION_HEADER),
                        nowSeconds = store.nowSeconds(),
                    )
                ) {
                    VerifiedAdmissionResult.NotRequired -> Unit
                    is VerifiedAdmissionResult.Verified -> claim = checked.claim
                    is VerifiedAdmissionResult.Refused -> {
                        exchange.responseHeaders.add(MailboxProtocol.REFUSAL_HEADER, checked.refusal.wireName)
                        return respond(exchange, checked.refusal.status, ByteArray(0))
                    }
                }
            }
        }

        val outcome = if (store != null) {
            store.publishWithPolicy(
                mailboxId = mailboxId,
                operationId = operationId,
                bytes = body,
                requireRegistration = requireRegistration,
                maxBytesPerCommunity = registry?.maxBytesPerCommunity,
                admissionClaim = claim,
            )
        } else {
            mailbox.publish(mailboxId, operationId, body)
        }

        respondToPublish(exchange, outcome)
    }

    private fun handleDeviceProfile(exchange: HttpExchange, store: SqliteMailbox, origin: String) {
        exchange.responseHeaders.set("Cache-Control", "no-store")
        val host = singleHeader(exchange, "Host")
        if (host != java.net.URI(origin).rawAuthority && host != "127.0.0.1:$boundPort") {
            return respond(exchange, 421, ByteArray(0))
        }
        val path = exchange.requestURI.rawPath
        if (exchange.requestURI.isAbsolute || exchange.requestURI.rawQuery != null ||
            exchange.requestHeaders.containsKey("Content-Encoding") || exchange.requestHeaders.containsKey("Trailer")
        ) return respond(exchange, 400, ByteArray(0))

        if (path == "/r/1/writers") {
            if (exchange.requestMethod != "POST") return respond(exchange, 405, ByteArray(0))
            if (singleHeader(exchange, "Content-Type") != "application/json") return respond(exchange, 415, ByteArray(0))
            val signature = singleHeader(exchange, "X-Lazi-Issuer-Signature")
                ?: return respond(exchange, 401, ByteArray(0))
            val bytes = exchange.requestBody.readNBytes(4097)
            if (bytes.size > 4096) return respond(exchange, 413, ByteArray(0))
            val registration = RelayEnrollment.registration(bytes) ?: return respond(exchange, 400, ByteArray(0))
            val status = store.registerDeviceWriter(registration, signature, origin, ::chargeRoute)
            if (status == 429) exchange.responseHeaders.set("Retry-After", "1")
            return respond(exchange, status, ByteArray(0))
        }

        // Nothing below asks whether the route exists before the credential has verified: an
        // unknown route gets the answer a known one gets, and 401 where everything else is well formed.
        val route = path.removePrefix("/r/1/m/")
        if (!MailboxId.isValid(route)) return respond(exchange, 404, ByteArray(0))
        if (exchange.requestMethod == "GET") return handleDeviceRead(exchange, store, route, origin)
        if (exchange.requestMethod != "PUT") return respond(exchange, 405, ByteArray(0))
        if (singleHeader(exchange, "Content-Type") != DeviceWrite.CONTENT_TYPE) return respond(exchange, 415, ByteArray(0))
        val operation = singleHeader(exchange, MailboxProtocol.OPERATION_HEADER)
        if (operation == null || DeviceWrite.attemptStart(operation) == null) return respond(exchange, 400, ByteArray(0))
        val service = singleHeader(exchange, "X-Lazi-Service")
        if (service != store.serviceDid) return respond(exchange, 401, ByteArray(0))
        val input = singleHeader(exchange, "Signature-Input") ?: return respond(exchange, 401, ByteArray(0))
        val signature = singleHeader(exchange, "Signature") ?: return respond(exchange, 401, ByteArray(0))
        val digest = singleHeader(exchange, "Content-Digest") ?: return respond(exchange, 400, ByteArray(0))
        val bytes = exchange.requestBody.readNBytes(maxRequestBytes + 1)
        if (bytes.size > maxRequestBytes) return respond(exchange, 413, ByteArray(0))
        if (digest != DeviceWrite.digest(bytes)) return respond(exchange, 400, ByteArray(0))
        val proof = DeviceWrite.parse(origin, path, digest, service, operation, input, signature)
            ?: return respond(exchange, 401, ByteArray(0))
        respondToPublish(exchange, store.publishFromDevice(route, operation, bytes, proof, ::chargeRoute))
    }

    /**
     * The route's own bucket, keyed on the route rather than any caller identity. The store calls
     * this only after the request authenticated, so a caller without a credential spends nothing.
     */
    private fun chargeRoute(route: String): Boolean = limiter == null || limiter.allowRoute(route)

    private fun handleDeviceRead(exchange: HttpExchange, store: SqliteMailbox, route: String, origin: String) {
        val lengths = exchange.requestHeaders["Content-Length"]
        if (lengths != null && lengths.singleOrNull() != "0" || exchange.requestHeaders.containsKey("Transfer-Encoding")) {
            return respond(exchange, 400, ByteArray(0))
        }
        val token = singleHeader(exchange, "Authorization")?.takeIf { it.startsWith("Bearer ", ignoreCase = true) }?.substring(7)
        if (token == null || singleHeader(exchange, "X-Lazi-Service") != store.serviceDid) {
            exchange.responseHeaders.set("WWW-Authenticate", "Bearer")
            return respond(exchange, 401, ByteArray(0))
        }
        val cursorValues = exchange.requestHeaders["X-Lazi-Cursor"]
        val cursor = if (cursorValues == null) null else cursorValues.singleOrNull()?.let(FeedCursor::parse)
            ?: return respond(exchange, 400, ByteArray(0))
        val validators = normalizedValidators(exchange.requestHeaders["If-None-Match"].orEmpty())
        if ("*" in validators) return respond(exchange, 400, ByteArray(0))
        when (val feed = store.readDeviceFeed(route, origin, token, cursor, validators, ::chargeRoute)) {
            is DeviceFeed.Page -> {
                exchange.responseHeaders.set("ETag", feed.etag)
                exchange.responseHeaders.set("X-Lazi-Cursor", feed.cursor.toString())
                exchange.responseHeaders.set("X-Lazi-More", feed.more.toString())
                exchange.responseHeaders.set("Content-Type", DeviceWrite.CONTENT_TYPE)
                respond(exchange, 200, MailboxFraming.encode(feed.frames))
            }
            is DeviceFeed.Unchanged -> {
                exchange.responseHeaders.set("ETag", feed.etag)
                respond(exchange, 304, ByteArray(0))
            }
            is DeviceFeed.Gap -> {
                exchange.responseHeaders.set("X-Lazi-Resume", feed.resume.toString())
                respond(exchange, 410, ByteArray(0))
            }
            DeviceFeed.Unauthorized -> {
                exchange.responseHeaders.set("WWW-Authenticate", "Bearer")
                respond(exchange, 401, ByteArray(0))
            }
            DeviceFeed.Limited -> {
                exchange.responseHeaders.set("Retry-After", "1")
                respond(exchange, 429, ByteArray(0))
            }
            DeviceFeed.Changed -> respond(exchange, 409, ByteArray(0))
            DeviceFeed.Unavailable -> respond(exchange, 503, ByteArray(0))
        }
    }

    private fun singleHeader(exchange: HttpExchange, name: String): String? =
        exchange.requestHeaders[name]?.singleOrNull()

    private fun respondToPublish(exchange: HttpExchange, outcome: PublishResult) {
        when (outcome) {
            is PublishResult.Accepted -> {
                exchange.responseHeaders.add(MailboxProtocol.CUSTODY_HEADER, outcome.receipt.detachedJws)
                exchange.responseHeaders.add(MailboxProtocol.EXPIRES_HEADER, outcome.expiresAtSeconds.toString())
                respond(exchange, if (outcome.duplicate) 200 else 201, outcome.receipt.assertion)
            }
            is PublishResult.Refused -> {
                when (outcome.reason) {
                    MailboxRejection.ADMISSION_SPENT ->
                        exchange.responseHeaders.add(MailboxProtocol.REFUSAL_HEADER, AdmissionRefusal.SPENT.wireName)
                    MailboxRejection.ADMISSION_REQUIRED ->
                        exchange.responseHeaders.add(MailboxProtocol.REFUSAL_HEADER, AdmissionRefusal.FORGED.wireName)
                    MailboxRejection.RATE_LIMITED -> exchange.responseHeaders.set("Retry-After", "1")
                    else -> Unit
                }
                respond(
                    exchange,
                    when (outcome.reason) {
                        MailboxRejection.MALFORMED_ID, MailboxRejection.EMPTY,
                        MailboxRejection.MALFORMED_OPERATION -> 400
                        MailboxRejection.ADMISSION_REQUIRED -> AdmissionRefusal.FORGED.status
                        MailboxRejection.UNREGISTERED -> 403
                        MailboxRejection.DEVICE_AUTHORITY -> 401
                        MailboxRejection.EXPIRED_ATTEMPT -> 410
                        MailboxRejection.CLOCK_UNAVAILABLE -> 503
                        MailboxRejection.MALFORMED_ENVELOPE -> 422
                        MailboxRejection.TOO_LARGE -> 413
                        MailboxRejection.DIGEST_CONFLICT -> 409
                        MailboxRejection.ADMISSION_SPENT -> AdmissionRefusal.SPENT.status
                        MailboxRejection.RATE_LIMITED -> 429
                        MailboxRejection.MAILBOX_FULL, MailboxRejection.STORE_FULL,
                        MailboxRejection.MAILBOX_BYTES_FULL, MailboxRejection.STORE_BYTES_FULL -> 507
                    },
                    ByteArray(0),
                )
            }
        }
    }

    private fun handleGet(exchange: HttpExchange, mailboxId: String) {
        val since = when (val parsed = parseSinceQuery(exchange.requestURI.rawQuery)) {
            SinceQuery.Absent -> null
            is SinceQuery.Valid -> parsed.value
            SinceQuery.Invalid -> return respond(exchange, 400, ByteArray(0))
        }
        val validators = normalizedValidators(exchange.requestHeaders["If-None-Match"].orEmpty())
        val snapshot = if (validators.isEmpty()) {
            mailbox.collectSnapshot(mailboxId, since)
        } else {
            mailbox.collectConditionally(mailboxId, since) { etag ->
                "*" in validators || etag.removePrefix("W/").trim() in validators
            }
        }
        exchange.responseHeaders.add("ETag", snapshot.etag)
        exchange.responseHeaders.add(LOG_HEAD_HEADER, snapshot.logHead.toString())

        if (snapshot.notModified) {
            return respond(exchange, 304, ByteArray(0))
        }
        respond(exchange, 200, MailboxFraming.encode(snapshot.entries.map { it.bytes }))
    }

    private sealed interface SinceQuery {
        data object Absent : SinceQuery
        data class Valid(val value: Long) : SinceQuery
        data object Invalid : SinceQuery
    }

    private fun parseSinceQuery(rawQuery: String?): SinceQuery {
        if (rawQuery.isNullOrEmpty()) return SinceQuery.Absent
        var sinceValue: Long? = null
        for (part in rawQuery.split('&')) {
            if (part.isEmpty()) continue
            val eq = part.indexOf('=')
            if (eq <= 0) return SinceQuery.Invalid
            val key = part.substring(0, eq)
            val value = part.substring(eq + 1)
            if (key == "since") {
                if (sinceValue != null) return SinceQuery.Invalid
                if (value.isEmpty() || !value.all { it in '0'..'9' }) return SinceQuery.Invalid
                val parsed = value.toLongOrNull() ?: return SinceQuery.Invalid
                sinceValue = parsed
            }
        }
        return sinceValue?.let { SinceQuery.Valid(it) } ?: SinceQuery.Absent
    }

    private fun normalizedValidators(headers: List<String>): Set<String> {
        if (headers.singleOrNull()?.trim() == "*") return setOf("*")
        return buildSet {
            for (header in headers) {
                for (tag in ENTITY_TAG_IN_LIST.findAll(header)) add(tag.groupValues[1])
            }
        }
    }

    private fun respond(exchange: HttpExchange, code: Int, body: ByteArray) {
        exchange.sendResponseHeaders(code, if (body.isEmpty()) -1L else body.size.toLong())
        if (body.isNotEmpty()) exchange.responseBody.use { it.write(body) }
    }
}

/** A count and per-entry big-endian lengths; no expansion through the middle. */
public object MailboxFraming {
    public fun encode(entries: List<ByteArray>): ByteArray {
        val total = 4 + entries.sumOf { 4 + it.size }
        val out = ByteArray(total)
        writeInt(out, 0, entries.size)
        var offset = 4
        for (entry in entries) {
            writeInt(out, offset, entry.size)
            entry.copyInto(out, offset + 4)
            offset += 4 + entry.size
        }
        return out
    }

    public fun decode(bytes: ByteArray): List<ByteArray>? {
        if (bytes.size < 4) return null
        val input = bytes.copyOf()
        val count = readInt(input, 0) ?: return null
        if (count !in 0..4_096) return null
        var offset = 4
        val entries = ArrayList<ByteArray>(count)
        repeat(count) {
            if (offset + 4 > input.size) return null
            val length = readInt(input, offset) ?: return null
            if (length <= 0 || offset + 4 + length > input.size) return null
            entries += input.copyOfRange(offset + 4, offset + 4 + length)
            offset += 4 + length
        }
        return if (offset == input.size) entries else null
    }

    private fun writeInt(target: ByteArray, at: Int, value: Int) {
        repeat(4) { target[at + it] = (value ushr (24 - it * 8)).toByte() }
    }

    private fun readInt(source: ByteArray, at: Int): Int? {
        var value = 0L
        repeat(4) { value = (value shl 8) or (source[at + it].toLong() and 255) }
        return if (value <= Int.MAX_VALUE) value.toInt() else null
    }
}
