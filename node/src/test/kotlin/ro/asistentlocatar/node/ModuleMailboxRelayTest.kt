package ro.asistentlocatar.node

import ro.asistentlocatar.artifacts.RelayEnrollment
import ro.asistentlocatar.core.port.MailboxProtocol
import ro.asistentlocatar.signing.HouseholdKey
import java.io.File
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.sql.DriverManager
import java.util.Base64
import java.util.HexFormat
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.*

/**
 * Failing-first relay contract tests for card 0219 / `relay-hardening-contract.md` §4 item 4:
 * - `/admin/communities` registers optional `moduleMailboxIds` (0..4 unique 32-hex ids).
 * - Registration-gated mode accepts registered module mailboxes and rejects unregistered ones with `403`.
 * - Public `/r/1/` routes accept `moduleRoutes` written by a building's current device credential
 *   and read with its building read token, while rejecting writers from another building with `403`.
 * - Module mailbox & module route capacity and rate limits are strictly isolated from essential
 *   community/pending/primary-route capacity.
 */
class ModuleMailboxRelayTest {
    private val now = AtomicLong(1_796_472_000L)
    private val hex = HexFormat.of()
    private val origin = "https://relay.example:8443"
    private val serviceKey = HouseholdKey.fromSeed(seed(94))
    private val issuerA = HouseholdKey.fromSeed(seed(41))
    private val issuerB = HouseholdKey.fromSeed(seed(51))
    private val writerAKey = seed(43)
    private val writerA = HouseholdKey.fromSeed(writerAKey)
    private val writerBKey = seed(53)
    private val writerB = HouseholdKey.fromSeed(writerBKey)
    private val operatorToken = "operator-secret-0219"

    private val mainMailbox = "11111111111111111111111111111111"
    private val pendingMailbox = "22222222222222222222222222222222"
    private val modContactsMailbox = "3f9c0e5a7b21d48e96a0c4f1d2e87b35"
    private val modReportsMailbox = "a81d4c2e9f07b35d6c18e2a4f9b0d713"
    private val unregisteredMailbox = "99999999999999999999999999999999"

    private val primaryRouteA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    private val modRouteA1 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    private val modRouteA2 = "cccccccccccccccccccccccccccccccc"
    private val primaryRouteB = "dddddddddddddddddddddddddddddddd"
    private val keyIdA = "1".repeat(32)
    private val keyIdB = "2".repeat(32)
    private val readTokenA = hex.formatHex(seed(61))
    private val readTokenB = hex.formatHex(seed(62))

    private val client = HttpClient.newHttpClient()

    @AfterTest fun closeClient() = client.close()

    @Test fun `admin communities registers moduleMailboxIds, enforces bounds, and gates unregistered writes with 403`() {
        SqliteMailbox.inMemory({ now.get() }, CustodySigner(serviceKey)).use { store ->
            val registry = CommunityRegistry(store, now::get)
            val service = MailboxService(
                mailbox = store,
                port = 0,
                registry = registry,
                operatorToken = operatorToken,
                requireRegistration = true,
            )
            service.start()
            try {
                val base = "http://127.0.0.1:${service.boundPort}"

                // 1. Valid registration with 2 moduleMailboxIds -> 201
                val validJson = """
                    {
                      "communityId": "demo-1",
                      "issuerDid": "${issuerA.did}",
                      "mailboxId": "$mainMailbox",
                      "pendingMailboxId": "$pendingMailbox",
                      "moduleMailboxIds": ["$modContactsMailbox", "$modReportsMailbox"]
                    }
                """.trimIndent()
                assertEquals(201, postAdmin(base, "/admin/communities", validJson))
                assertEquals(
                    listOf(modContactsMailbox, modReportsMailbox),
                    registry.find("demo-1")?.moduleMailboxIds,
                )

                // 2. Registered module mailbox accepts PUT -> 201; unregistered mailbox -> 403
                assertEquals(201, putLegacy(base, modContactsMailbox, "op-mod-1", frame(128, fill = 1)))
                assertEquals(403, putLegacy(base, unregisteredMailbox, "op-unreg-1", frame(128, fill = 2)))

                // 3. Reject >4 moduleMailboxIds, duplicates, collision with mailboxId/pending, non-string element -> 400
                val fiveIds = (1..5).map { "$it".repeat(32) }.joinToString(",") { "\"$it\"" }
                assertEquals(
                    400,
                    postAdmin(
                        base,
                        "/admin/communities",
                        """{"communityId":"demo-2","issuerDid":"${issuerB.did}","mailboxId":"${"6".repeat(32)}","moduleMailboxIds":[$fiveIds]}""",
                    ),
                )
                assertEquals(
                    400,
                    postAdmin(
                        base,
                        "/admin/communities",
                        """{"communityId":"demo-2","issuerDid":"${issuerB.did}","mailboxId":"${"6".repeat(32)}","moduleMailboxIds":["${"7".repeat(32)}","${"7".repeat(32)}"]}""",
                    ),
                )
                assertEquals(
                    400,
                    postAdmin(
                        base,
                        "/admin/communities",
                        """{"communityId":"demo-2","issuerDid":"${issuerB.did}","mailboxId":"${"6".repeat(32)}","moduleMailboxIds":["${"6".repeat(32)}"]}""",
                    ),
                )
                assertEquals(
                    400,
                    postAdmin(
                        base,
                        "/admin/communities",
                        """{"communityId":"demo-2","issuerDid":"${issuerB.did}","mailboxId":"${"6".repeat(32)}","moduleMailboxIds":[123]}""",
                    ),
                )

                // 4. Another community claiming demo-1's moduleMailboxId -> 409
                assertEquals(
                    409,
                    postAdmin(
                        base,
                        "/admin/communities",
                        """{"communityId":"demo-2","issuerDid":"${issuerB.did}","mailboxId":"${"6".repeat(32)}","moduleMailboxIds":["$modContactsMailbox"]}""",
                    ),
                )
            } finally {
                service.stop()
            }
        }
    }

    @Test fun `legacy module mailbox pressure hits 507 without spending essential community or pending capacity`() {
        SqliteMailbox.inMemory(
            now = { now.get() },
            signer = CustodySigner(serviceKey),
            maxEntryBytes = 1_024,
            maxEntriesPerMailbox = 4,
            maxBytesPerMailbox = 4_096,
            maxEntriesPerPendingMailbox = 2,
            maxBytesPerPendingMailbox = 2_048,
            maxEntriesOutsideRoutes = 6,
            maxBytesOutsideRoutes = 6_144,
            maxEntriesTotal = 16,
            maxBytesTotal = 16_384,
        ).use { store ->
            val registry = CommunityRegistry(store, now::get, maxBytesPerCommunity = 5_120)
            assertIs<RegistrationResult.Registered>(
                registry.register(
                    communityId = "demo-cap",
                    issuerDid = issuerA.did,
                    mailboxId = mainMailbox,
                    pendingMailboxId = pendingMailbox,
                    moduleMailboxIds = listOf(modContactsMailbox),
                ),
            )
            val service = MailboxService(
                mailbox = store,
                port = 0,
                maxRequestBytes = 1_024,
                registry = registry,
                operatorToken = operatorToken,
                requireRegistration = true,
            )
            service.start()
            try {
                val base = "http://127.0.0.1:${service.boundPort}"
                // Saturate the module mailbox completely (4 entries of 1024 B = 4096 B == maxBytesPerCommunity!).
                repeat(4) { i ->
                    assertEquals(201, putLegacy(base, modContactsMailbox, "op-m-$i", frame(1_024, fill = (i + 1).toByte())))
                }
                assertEquals(507, putLegacy(base, modContactsMailbox, "op-m-over", frame(1_024, fill = 99)))

                // Essential community mailbox AND pending mailbox MUST still have their full capacity!
                repeat(4) { i ->
                    assertEquals(
                        201,
                        putLegacy(base, mainMailbox, "op-main-$i", frame(1_024, fill = (10 + i).toByte())),
                        "module mailbox saturation must not crowd out essential community mailbox writes (entry $i)",
                    )
                }
                assertEquals(
                    201,
                    putLegacy(base, pendingMailbox, "op-pend-1", frame(512, fill = 20)),
                    "module mailbox saturation must not crowd out pending mailbox writes",
                )
            } finally {
                service.stop()
            }
        }
    }

    @Test fun `protected module route accepts current building credential, isolates capacity and rate limits, and refuses other buildings with 403`() {
        SqliteMailbox.inMemory(
            now = { now.get() },
            signer = CustodySigner(serviceKey),
            maxEntryBytes = 1_024,
            maxEntriesPerMailbox = 4,
            maxBytesPerMailbox = 4_096,
            maxEntriesPerRoute = 6,
            maxBytesPerRoute = 6_144,
            maxEntriesPerModuleRoute = 3,
            maxBytesPerModuleRoute = 3_072,
            maxEntriesModuleRoutesTotal = 4,
            maxBytesModuleRoutesTotal = 4_096,
            maxEntriesTotal = 16,
            maxBytesTotal = 16_384,
        ).use { store ->
            val limiter = RateLimiter(now::get)
            val service = MailboxService(
                mailbox = store,
                port = 0,
                maxRequestBytes = 1_024,
                limiter = limiter,
                operatorToken = operatorToken,
                deviceOrigin = origin,
            )
            service.start()
            try {
                val base = "http://127.0.0.1:${service.boundPort}"
                // Seed building A with primaryRouteA + two module routes, and building B with primaryRouteB.
                val seedA = """
                    {
                      "building": "building-a",
                      "route": "$primaryRouteA",
                      "issuerDid": "${issuerA.did}",
                      "readVerifier": "${readVerifier(readTokenA)}",
                      "moduleRoutes": ["$modRouteA1", "$modRouteA2"]
                    }
                """.trimIndent()
                val seedB = """
                    {
                      "building": "building-b",
                      "route": "$primaryRouteB",
                      "issuerDid": "${issuerB.did}",
                      "readVerifier": "${readVerifier(readTokenB)}"
                    }
                """.trimIndent()
                assertEquals(201, postAdmin(base, "/admin/routes", seedA))
                assertEquals(201, postAdmin(base, "/admin/routes", seedB))

                // Enroll writerA on building-a and writerB on building-b.
                assertEquals(201, enrollWriter(base, "building-a", primaryRouteA, keyIdA, writerA.did, issuerA))
                assertEquals(201, enrollWriter(base, "building-b", primaryRouteB, keyIdB, writerB.did, issuerB))

                // Legacy /m/ on a module route returns 404 without spending any allowance.
                val trackedBeforeLegacyProbe = limiter.tracked()
                assertEquals(404, sendRaw(base, "/m/$modRouteA1", "GET", ByteArray(0), emptyMap()).statusCode())
                assertEquals(trackedBeforeLegacyProbe, limiter.tracked())

                // Building A's current device credential writes to building A's module route -> 201!
                val sealedMod1 = frame(512, fill = 7)
                assertEquals(
                    201,
                    writeDevice(base, modRouteA1, operationId(1), sealedMod1, keyIdA, writerAKey).statusCode(),
                )
                // Building A's read token reads the module route feed -> 200 with framed entry & headers!
                val feedRes = readDeviceFeed(base, modRouteA1, readTokenA)
                assertEquals(200, feedRes.statusCode())
                assertEquals(DeviceWrite.CONTENT_TYPE, feedRes.headers().firstValue("Content-Type").orElse(null))
                assertNotNull(feedRes.headers().firstValue("ETag").orElse(null))
                assertNotNull(feedRes.headers().firstValue("X-Lazi-Cursor").orElse(null))
                val decoded = assertNotNull(MailboxFraming.decode(feedRes.body()))
                assertEquals(1, decoded.size)
                assertContentEquals(sealedMod1, decoded.single())

                // Building B's writer attempting to write to Building A's module route -> 403!
                assertEquals(
                    403,
                    writeDevice(base, modRouteA1, operationId(2), frame(512, fill = 8), keyIdB, writerBKey).statusCode(),
                )
                // Building B's read token attempting to read Building A's module route -> 401!
                assertEquals(401, readDeviceFeed(base, modRouteA1, readTokenB).statusCode())
                // Unknown module route -> 401 (relay-device-write-v1 rule 5).
                assertEquals(
                    401,
                    writeDevice(base, unregisteredMailbox, operationId(3), frame(512, fill = 9), keyIdA, writerAKey).statusCode(),
                )

                // Fill modRouteA1 to its 3-entry cap -> 4th entry gets 507; fill modRouteA2 to total module cap 4 -> 507.
                assertEquals(201, writeDevice(base, modRouteA1, operationId(4), frame(512, fill = 10), keyIdA, writerAKey).statusCode())
                assertEquals(201, writeDevice(base, modRouteA1, operationId(5), frame(512, fill = 11), keyIdA, writerAKey).statusCode())
                assertEquals(507, writeDevice(base, modRouteA1, operationId(6), frame(512, fill = 12), keyIdA, writerAKey).statusCode())
                assertEquals(201, writeDevice(base, modRouteA2, operationId(7), frame(512, fill = 13), keyIdA, writerAKey).statusCode())
                assertEquals(507, writeDevice(base, modRouteA2, operationId(8), frame(512, fill = 14), keyIdA, writerAKey).statusCode())

                // Even after all module routes are completely saturated at 507, essential primaryRouteA STILL works!
                repeat(6) { i ->
                    assertEquals(
                        201,
                        writeDevice(base, primaryRouteA, operationId(20 + i), frame(512, fill = (30 + i).toByte()), keyIdA, writerAKey).statusCode(),
                        "module route saturation must not spend primary route essential capacity (entry $i)",
                    )
                }
                // Exhaust modRouteA1's rate bucket (30 burst) -> 429; primaryRouteA read/bucket stays unaffected!
                var saw429 = false
                repeat(35) {
                    if (readDeviceFeed(base, modRouteA1, readTokenA).statusCode() == 429) saw429 = true
                }
                assertTrue(saw429, "expected module route rate bucket to hit 429")
                assertEquals(
                    200,
                    readDeviceFeed(base, primaryRouteA, readTokenA).statusCode(),
                    "module route rate limit must not drain primary route allowance",
                )

                // NB6 regression: signed unicode escape \u+001 rejected with 400 on strict admin JSON parser.
                val badUnicode = """{"building":"b-u","route":"${"a".repeat(32)}","issuerDid":"${issuerA.did}","moduleRoutes":["\u+001"]}"""
                assertEquals(400, postAdmin(base, "/admin/routes", badUnicode))

                // B8 regression: conflicting moduleRoutes during re-seed must NOT commit readVerifier!
                val routeNoVerifier = "55555555555555555555555555555555"
                val issuerC = HouseholdKey.fromSeed(seed(33))
                val tokenC = "55".repeat(32)
                assertEquals(
                    RouteSeeding.CREATED,
                    store.seedDeviceRoute(
                        DeviceRoute(
                            building = "building-c",
                            route = routeNoVerifier,
                            issuerDid = issuerC.did,
                            origin = origin,
                            serviceDid = serviceKey.did,
                        ),
                        verifier = null,
                    ),
                )
                val conflictingReseed = """
                    {
                      "building": "building-c",
                      "route": "$routeNoVerifier",
                      "issuerDid": "${issuerC.did}",
                      "readVerifier": "${readVerifier(tokenC)}",
                      "moduleRoutes": ["$primaryRouteA"]
                    }
                """.trimIndent()
                assertEquals(409, postAdmin(base, "/admin/routes", conflictingReseed))
                assertTrue(
                    readDeviceFeed(base, routeNoVerifier, tokenC).statusCode() != 200,
                    "readVerifier must not be committed when seedDeviceRoute returns 409 CONFLICT (B8)",
                )
            } finally {
                service.stop()
            }
        }
    }

    @Test fun `v6 store migrates cleanly to v7 with module mailbox and device module route tables intact`() {
        val dir = File.createTempFile("lazi-migrate-v6-v7-", "").apply { delete(); mkdirs() }
        try {
            val path = File(dir, "mailbox.db")
            SqliteMailbox.open(path, { now.get() }, CustodySigner(serviceKey)).use { store ->
                assertIs<PublishResult.Accepted>(store.publish(mainMailbox, "op-pre", frame(128, fill = 1)))
            }
            // Downgrade fixture to exact v6 schema (drop v7 tables and set user_version = 6).
            DriverManager.getConnection("jdbc:sqlite:${path.absolutePath}").use { c ->
                c.createStatement().use { st ->
                    st.executeUpdate("DROP TABLE IF EXISTS community_module_mailbox")
                    st.executeUpdate("DROP TABLE IF EXISTS device_module_route")
                    st.executeUpdate("PRAGMA user_version = 6")
                }
            }
            SqliteMailbox.open(path, { now.get() + 10 }, CustodySigner(serviceKey)).use { store ->
                assertEquals(1, store.collect(mainMailbox).size)
                val reg = CommunityRegistry(store, now::get)
                assertIs<RegistrationResult.Registered>(
                    reg.register(
                        communityId = "demo-v7",
                        issuerDid = issuerA.did,
                        mailboxId = mainMailbox,
                        moduleMailboxIds = listOf(modContactsMailbox),
                    ),
                )
                assertEquals(listOf(modContactsMailbox), reg.find("demo-v7")?.moduleMailboxIds)
            }
        } finally {
            check(dir.deleteRecursively())
        }
    }

    // --- helpers --------------------------------------------------------------

    private fun postAdmin(base: String, path: String, json: String): Int {
        val req = HttpRequest.newBuilder(URI("$base$path"))
            .POST(HttpRequest.BodyPublishers.ofString(json))
            .header("X-Lazi-Operator", operatorToken)
            .header("Content-Type", "application/json")
            .build()
        return client.send(req, HttpResponse.BodyHandlers.discarding()).statusCode()
    }

    private fun putLegacy(base: String, mailbox: String, opId: String, bytes: ByteArray): Int {
        val req = HttpRequest.newBuilder(URI("$base/m/$mailbox"))
            .PUT(HttpRequest.BodyPublishers.ofByteArray(bytes))
            .header(MailboxProtocol.OPERATION_HEADER, opId)
            .build()
        return client.send(req, HttpResponse.BodyHandlers.discarding()).statusCode()
    }

    private fun enrollWriter(
        base: String,
        building: String,
        route: String,
        keyId: String,
        writerDid: String,
        issuer: HouseholdKey,
    ): Int {
        val fields = linkedMapOf(
            "typ" to RelayEnrollment.REGISTRATION,
            "building" to building,
            "route" to route,
            "origin" to origin,
            "service" to serviceKey.did,
            "keyId" to keyId,
            "writer" to writerDid,
            "expires" to (now.get() + 3_600L).toString(),
        )
        val record = RelayEnrollment.canonical(fields)
        val sig = RelayEnrollment.sign(fields, issuer)
        val req = HttpRequest.newBuilder(URI("$base/r/1/writers"))
            .POST(HttpRequest.BodyPublishers.ofByteArray(record))
            .header("Content-Type", "application/json")
            .header("X-Lazi-Issuer-Signature", sig)
            .build()
        return client.send(req, HttpResponse.BodyHandlers.discarding()).statusCode()
    }

    private fun writeDevice(
        base: String,
        route: String,
        operation: String,
        bytes: ByteArray,
        keyId: String,
        signerSeed: ByteArray,
    ): HttpResponse<ByteArray> {
        val path = "/r/1/m/$route"
        val digest = DeviceWrite.digest(bytes)
        val created = now.get()
        val expires = created + 120L
        val covered = """("@method" "@target-uri" "content-type" "content-digest" "x-lazi-service" "x-lazi-operation")"""
        val params = """$covered;created=$created;expires=$expires;keyid="$keyId";alg="ed25519";tag="lazi-write-v1""""
        val sigBase = listOf(
            """"@method": PUT""",
            """"@target-uri": $origin$path""",
            """"content-type": ${DeviceWrite.CONTENT_TYPE}""",
            """"content-digest": $digest""",
            """"x-lazi-service": ${serviceKey.did}""",
            """"x-lazi-operation": $operation""",
            """"@signature-params": $params""",
        ).joinToString("\n")
        val signatureBytes = signEd25519(signerSeed, sigBase.encodeToByteArray())
        val sigHeader = "lazi=:${Base64.getEncoder().encodeToString(signatureBytes)}:"
        val headers = mapOf(
            "Content-Type" to DeviceWrite.CONTENT_TYPE,
            "Content-Digest" to digest,
            "X-Lazi-Service" to serviceKey.did,
            MailboxProtocol.OPERATION_HEADER to operation,
            "Signature-Input" to "lazi=$params",
            "Signature" to sigHeader,
        )
        return sendRaw(base, path, "PUT", bytes, headers)
    }

    private fun readDeviceFeed(base: String, route: String, token: String): HttpResponse<ByteArray> =
        sendRaw(
            base,
            "/r/1/m/$route",
            "GET",
            ByteArray(0),
            mapOf(
                "Authorization" to "Bearer $token",
                "X-Lazi-Service" to serviceKey.did,
            ),
        )

    private fun sendRaw(
        base: String,
        path: String,
        method: String,
        body: ByteArray,
        headers: Map<String, String>,
    ): HttpResponse<ByteArray> {
        val builder = HttpRequest.newBuilder(URI("$base$path"))
        when (method) {
            "GET" -> builder.GET()
            "PUT" -> builder.PUT(HttpRequest.BodyPublishers.ofByteArray(body))
            "POST" -> builder.POST(HttpRequest.BodyPublishers.ofByteArray(body))
            else -> error("Unsupported $method")
        }
        headers.forEach { (k, v) -> builder.header(k, v) }
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofByteArray())
    }

    private fun operationId(seq: Int): String {
        val ms = now.get() * 1000L
        val hi = (ms shl 16) or (0x7L shl 12) or (seq.toLong() and 0xFFFL)
        val lo = (0x8000_0000_0000_0000UL or (seq.toULong() and 0x3FFF_FFFF_FFFF_FFFFUL)).toLong()
        val raw = "%016x%016x".format(hi, lo)
        return "${raw.substring(0, 8)}-${raw.substring(8, 12)}-${raw.substring(12, 16)}-${raw.substring(16, 20)}-${raw.substring(20, 32)}"
    }

    private fun seed(byte: Int): ByteArray = ByteArray(32) { ((it + byte) and 0xFF).toByte() }

    private fun signEd25519(rawSeed: ByteArray, message: ByteArray): ByteArray {
        val pkcs8Prefix = byteArrayOf(
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
        )
        val key = KeyFactory.getInstance("Ed25519").generatePrivate(PKCS8EncodedKeySpec(pkcs8Prefix + rawSeed))
        return Signature.getInstance("Ed25519").run {
            initSign(key)
            update(message)
            sign()
        }
    }
}
