package ro.asistentlocatar.node

import app.cash.sqldelight.db.QueryResult
import app.cash.sqldelight.db.SqlCursor
import app.cash.sqldelight.db.SqlDriver
import app.cash.sqldelight.db.SqlPreparedStatement
import app.cash.sqldelight.driver.jdbc.sqlite.JdbcSqliteDriver
import ro.asistentlocatar.artifacts.CustodyIntake
import ro.asistentlocatar.artifacts.CustodyIntakeResult
import ro.asistentlocatar.artifacts.RelayEnrollment
import ro.asistentlocatar.core.port.MailboxProtocol
import ro.asistentlocatar.node.db.MailboxDatabase
import ro.asistentlocatar.signing.HouseholdKey
import java.io.File
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.sql.DriverManager
import java.util.Base64
import java.util.HexFormat
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.*

/**
 * The relay's trial step for release 0.13: one test per row of the table in
 * relay-hardening-contract, "Trial step for release 0.13" (cards 0244 and 0245).
 * Each was reproduced on the deployed build as R1, R3, R4, R5, R7 or R8 of the use-case map.
 */
class RelayTrialStepTest {
    private val now = AtomicLong(1_796_472_000)
    private val hex = HexFormat.of()
    private val origin = "https://relay.example:8443"
    private val serviceKey = HouseholdKey.fromSeed(seed(94))
    private val issuer = HouseholdKey.fromSeed(seed(41))
    private val resident = HouseholdKey.fromSeed(seed(42))
    private val writer = HouseholdKey.fromSeed(seed(43))
    private val newcomer = HouseholdKey.fromSeed(seed(44))
    private val stranger = seed(48)
    private val building = "building-1"
    private val route = "a".repeat(32)
    private val neighbourRoute = "b".repeat(32)
    private val unknownRoute = "e".repeat(32)
    private val legacyMailbox = "c".repeat(32)
    private val keyId = "1".repeat(32)
    private val readToken = hex.formatHex(seed(61))
    private val wrongToken = hex.formatHex(seed(62))
    private val client = HttpClient.newHttpClient()

    @AfterTest fun closeClient() = client.close()

    // --- R3: authenticate before counting -------------------------------------

    @Test fun `31 reads without a valid token spend nothing, and the building's read is still answered`() {
        provision(store()).use { s ->
            serve(s, RateLimiter(now::get)) { base ->
                val refused = (0 until 31).map { i -> feed(base, token = if (i % 2 == 0) null else wrongToken).statusCode() }
                val read = feed(base)
                assertEquals(200, read.statusCode(), "an authenticated read after 31 unauthenticated ones")
                assertEquals(304, feed(base, etag = read.header("ETag")).statusCode())
                assertEquals(List(31) { 401 }, refused)
            }
        }
    }

    @Test fun `31 writes and 31 enrollments without a valid signature spend nothing, and a signed write is still answered`() {
        provision(store()).use { s ->
            serve(s, RateLimiter(now::get)) { base ->
                val sealed = frame()
                val writes = (0 until 31).map { i ->
                    val operation = operationId(100 + i)
                    val headers = when (i % 3) {
                        0 -> signedHeaders(route, operation, sealed) - "Signature-Input" - "Signature"
                        1 -> signedHeaders(route, operation, sealed, signer = stranger)
                        else -> signedHeaders(route, operation, sealed, key = "2".repeat(32))
                    }
                    send(base, "/r/1/m/$route", "PUT", sealed, headers).statusCode()
                }
                val enrollments = (0 until 31).map {
                    register(base, registration(route, "3".repeat(32), newcomer.did), signer = resident).statusCode()
                }
                assertEquals(201, write(base, route, operationId(1), sealed).statusCode(), "a signed write after 62 unsigned requests")
                assertEquals(201, register(base, registration(route, "3".repeat(32), newcomer.did)).statusCode())
                assertEquals(List(31) { 401 }, writes)
                assertEquals(List(31) { 401 }, enrollments)
            }
        }
    }

    @Test fun `31 legacy requests for a route address touch no allowance, and the protected read is still answered`() {
        val limiter = RateLimiter(now::get)
        provision(store()).use { s ->
            serve(s, limiter) { base ->
                val legacy = (0 until 31).map { i ->
                    if (i % 2 == 0) send(base, "/m/$route").statusCode() else send(base, "/m/$route", "PUT", frame()).statusCode()
                }
                assertEquals(0, limiter.tracked(), "a legacy answer for a route address keyed an allowance")
                assertEquals(200, feed(base).statusCode(), "the protected read after 31 legacy requests")
                assertEquals(List(31) { 404 }, legacy)
            }
        }
    }

    @Test fun `a legacy allowance spent on an address before it became a route is not the route's`() {
        store().use { s ->
            serve(s, RateLimiter(now::get)) { base ->
                val legacy = (0 until 31).map { send(base, "/m/$route").statusCode() }
                assertEquals(429, legacy.last(), "the legacy allowance of the address is spent")
                provision(s)
                assertEquals(200, feed(base).statusCode(), "the new route's first read")
                assertEquals(201, write(base, route, operationId(1), frame()).statusCode())
            }
        }
    }

    @Test fun `an authenticated caller over the allowance gets 429 with Retry-After, an unauthenticated one still 401`() {
        provision(store()).use { s ->
            serve(s, RateLimiter(now::get, burst = 2)) { base ->
                val operation = operationId(1)
                assertEquals(200, feed(base).statusCode())
                assertEquals(201, write(base, route, operation, frame()).statusCode())
                val read = feed(base)
                assertEquals(429, read.statusCode())
                assertEquals(listOf("1"), read.headers().allValues("Retry-After"))
                val repeat = write(base, route, operation, frame())
                assertEquals(429, repeat.statusCode())
                assertEquals(listOf("1"), repeat.headers().allValues("Retry-After"))
                val enrollment = register(base, registration(route, "3".repeat(32), newcomer.did))
                assertEquals(429, enrollment.statusCode())
                assertEquals(listOf("1"), enrollment.headers().allValues("Retry-After"))

                // While the route is over its allowance, a request without a credential is refused for that.
                assertEquals(401, feed(base, token = null).statusCode())
                assertEquals(401, feed(base, token = wrongToken).statusCode())
                assertEquals(401, send(base, "/r/1/m/$route", "PUT", frame(), signedHeaders(route, operation, frame(), signer = stranger)).statusCode())
                assertEquals(401, register(base, registration(route, "3".repeat(32), newcomer.did), signer = resident).statusCode())

                now.incrementAndGet()
                assertEquals(200, write(base, route, operation, frame()).statusCode(), "the repeat after a second")
            }
        }
    }

    // --- R1: 401 for a route that does not exist ------------------------------

    @Test fun `an unknown route answers every unauthenticated request exactly as a known route does`() {
        val operation = operationId(7)
        val sealed = frame()
        val oversized = ByteArray(65_597) { 1 }
        val unsealed = ByteArray(100) { 1 }
        val otherKey = "3".repeat(32)
        class Case(val name: String, val expected: Int, val request: (String, String) -> HttpResponse<ByteArray>)
        fun put(base: String, target: String, headers: Map<String, String>, bytes: ByteArray = sealed) =
            send(base, "/r/1/m/$target", "PUT", bytes, headers)
        fun post(base: String, fields: Map<String, String>, headers: Map<String, String>, bytes: ByteArray = RelayEnrollment.canonical(fields)) =
            send(base, "/r/1/writers", "POST", bytes, headers)
        fun issuerSigned(fields: Map<String, String>, signer: HouseholdKey = issuer) =
            mapOf("Content-Type" to "application/json", "X-Lazi-Issuer-Signature" to RelayEnrollment.sign(fields, signer))

        val cases = listOf(
            Case("PUT, no headers, no body", 415) { b, t -> send(b, "/r/1/m/$t", "PUT") },
            Case("PUT, wrong content type", 415) { b, t -> put(b, t, signedHeaders(t, operation, sealed) + ("Content-Type" to "text/plain")) },
            Case("PUT, no operation name", 400) { b, t -> put(b, t, signedHeaders(t, operation, sealed) - "X-Lazi-Operation") },
            Case("PUT, another service", 401) { b, t -> put(b, t, signedHeaders(t, operation, sealed) + ("X-Lazi-Service" to issuer.did)) },
            Case("PUT, missing signature", 401) { b, t -> put(b, t, signedHeaders(t, operation, sealed) - "Signature-Input" - "Signature") },
            Case("PUT, no digest", 400) { b, t -> put(b, t, signedHeaders(t, operation, sealed) - "Content-Digest") },
            Case("PUT, digest of other bytes", 400) { b, t -> put(b, t, signedHeaders(t, operation, frame(fill = 2))) },
            Case("PUT, body over the bound", 413) { b, t -> put(b, t, signedHeaders(t, operation, oversized), oversized) },
            Case("PUT, not a sealed frame", 422) { b, t -> put(b, t, signedHeaders(t, operation, unsealed), unsealed) },
            Case("PUT, bad signature (not the writer's key)", 401) { b, t -> put(b, t, signedHeaders(t, operation, sealed, signer = stranger)) },
            Case("PUT, unregistered key id", 401) { b, t -> put(b, t, signedHeaders(t, operation, sealed, key = "2".repeat(32))) },
            Case("PUT, signature expired", 401) { b, t -> put(b, t, signedHeaders(t, operation, sealed, created = now.get() - 600)) },
            Case("DELETE", 405) { b, t -> send(b, "/r/1/m/$t", "DELETE") },
            Case("POST writers, no headers, no body", 415) { b, _ -> send(b, "/r/1/writers", "POST") },
            Case("POST writers, wrong content type", 415) { b, t ->
                val fields = registration(t, otherKey, newcomer.did)
                post(b, fields, issuerSigned(fields) + ("Content-Type" to "text/plain"))
            },
            Case("POST writers, missing signature", 401) { b, t ->
                post(b, registration(t, otherKey, newcomer.did), mapOf("Content-Type" to "application/json"))
            },
            Case("POST writers, body over the bound", 413) { b, t ->
                post(b, registration(t, otherKey, newcomer.did), issuerSigned(registration(t, otherKey, newcomer.did)), ByteArray(4_097) { 'a'.code.toByte() })
            },
            Case("POST writers, not exactly a registration", 400) { b, t ->
                val fields = registration(t, otherKey, newcomer.did) + ("extra" to "x")
                post(b, fields, issuerSigned(fields))
            },
            Case("POST writers, bad signature (a resident's)", 401) { b, t ->
                val fields = registration(t, otherKey, newcomer.did)
                post(b, fields, issuerSigned(fields, signer = resident))
            },
            Case("POST writers, bad signature, another building", 401) { b, t ->
                val fields = registration(t, otherKey, newcomer.did, place = "building-9")
                post(b, fields, issuerSigned(fields, signer = resident))
            },
            Case("GET writers", 405) { b, _ -> send(b, "/r/1/writers") },
        )
        val table = mutableListOf("| request | known route | unknown route |", "| --- | --- | --- |")
        val mismatches = mutableListOf<String>()
        provision(store()).use { s ->
            serve(s) { base ->
                for (case in cases) {
                    val known = case.request(base, route).answer()
                    val unknown = case.request(base, unknownRoute).answer()
                    table += "| ${case.name} | ${known.status} | ${unknown.status} |"
                    if (known != unknown || known.status != case.expected) {
                        mismatches += "${case.name}: expected ${case.expected}; known $known; unknown $unknown"
                    }
                }
            }
        }
        println(table.joinToString("\n"))
        assertEquals(emptyList(), mismatches, table.joinToString("\n"))
    }

    @Test fun `a route that does not exist refuses even a credential that verifies with 401, and 403 stays for another route's writer`() {
        provision(store()).use { s ->
            serve(s) { base ->
                assertEquals(401, write(base, unknownRoute, operationId(1), frame()).statusCode(), "a registered writer's signed write to no route")
                assertEquals(401, register(base, registration(unknownRoute, "3".repeat(32), newcomer.did)).statusCode(), "the issuer's signed enrollment on no route")
                assertEquals(403, write(base, neighbourRoute, operationId(2), frame()).statusCode(), "a writer of another route")
                assertEquals(201, write(base, route, operationId(3), frame()).statusCode())
            }
        }
    }

    // --- R4: a route holds a month's work -------------------------------------

    @Test fun `a route accepts its 257th entry and more, while a legacy mailbox keeps 256`() {
        provision(store()).use { s ->
            fill(s, route, 300)
            serve(s) { base ->
                assertEquals(201, write(base, route, operationId(300), frame(fill = 9)).statusCode(), "route entry 301 over HTTP")
                val page = feed(base)
                assertEquals(200, page.statusCode())
                assertEquals("true", page.header("X-Lazi-More"))
            }
            repeat(256) { assertIs<PublishResult.Accepted>(s.publish(legacyMailbox, "op-$it", frame(fill = it.toByte())), "legacy entry ${it + 1}") }
            assertEquals(MailboxRejection.MAILBOX_FULL, assertIs<PublishResult.Refused>(s.publish(legacyMailbox, "op-256", frame())).reason)
        }
    }

    @Test fun `a full route answers 507 at its configured figure, a repeat still gets its receipt, and a legacy mailbox stops at its own`() {
        provision(SqliteMailbox.inMemory(now::get, CustodySigner(serviceKey), maxEntriesPerRoute = 260)).use { s ->
            fill(s, route, 260)
            repeat(256) { assertIs<PublishResult.Accepted>(s.publish(legacyMailbox, "op-$it", frame(fill = it.toByte()))) }
            serve(s) { base ->
                assertEquals(507, write(base, route, operationId(260), frame(fill = 9)).statusCode(), "route entry 261")
                assertEquals(200, write(base, route, operationId(0), frame(fill = 0)).statusCode(), "a repeat of entry 1 on a full route")
                assertEquals(507, send(base, "/m/$legacyMailbox", "PUT", frame(fill = 9), mapOf(MailboxProtocol.OPERATION_HEADER to "op-256")).statusCode(), "legacy entry 257")
            }
        }
        val entryBytes = frame().size.toLong()
        provision(SqliteMailbox.inMemory(now::get, CustodySigner(serviceKey), maxEntryBytes = entryBytes.toInt(), maxBytesPerRoute = 3 * entryBytes)).use { s ->
            fill(s, route, 3)
            serve(s) { base ->
                assertEquals(507, write(base, route, operationId(3), frame(fill = 9)).statusCode(), "a route at its byte figure")
            }
        }
    }

    @Test fun `a route's figures can be lowered but never raised above the store's`() {
        assertEquals(8_192, SqliteMailbox.MAX_ENTRIES_PER_ROUTE)
        assertEquals(64L * 1024 * 1024, SqliteMailbox.MAX_BYTES_PER_ROUTE)
        assertEquals(65_536, SqliteMailbox.MAX_ENTRIES_TOTAL)
        assertEquals(1024L * 1024 * 1024, SqliteMailbox.MAX_BYTES_TOTAL)
        assertEquals(256, SqliteMailbox.MAX_ENTRIES_PER_MAILBOX)
        val signer = CustodySigner(serviceKey)
        assertFailsWith<IllegalArgumentException> { SqliteMailbox.inMemory(now::get, signer, maxEntriesPerRoute = 65_537) }
        assertFailsWith<IllegalArgumentException> { SqliteMailbox.inMemory(now::get, signer, maxBytesPerRoute = SqliteMailbox.MAX_BYTES_TOTAL + 1) }
        assertFailsWith<IllegalArgumentException> { SqliteMailbox.inMemory(now::get, signer, maxEntriesPerRoute = 0) }
        assertFailsWith<IllegalArgumentException> { SqliteMailbox.inMemory(now::get, signer, maxBytesPerRoute = 0) }
        SqliteMailbox.inMemory(now::get, signer, maxEntriesPerRoute = 65_536, maxBytesPerRoute = SqliteMailbox.MAX_BYTES_TOTAL).close()
    }

    @Test fun `the route figures come from two settings, and a value the store cannot hold refuses to start`() {
        val entries = "LAZI_RELAY_ROUTE_MAX_ENTRIES"
        val bytes = "LAZI_RELAY_ROUTE_MAX_BYTES"
        assertEquals(RouteCapacity(8_192, 64L * 1024 * 1024), routeCapacity { null })
        assertEquals(RouteCapacity(1_000, 2_000_000), routeCapacity(mapOf(entries to "1000", bytes to "2000000")::get))
        assertEquals(RouteCapacity(65_536, 1_073_741_824), routeCapacity(mapOf(entries to "65536", bytes to "1073741824")::get))
        assertEquals(RouteCapacity(1, 65_596), routeCapacity(mapOf(entries to "1", bytes to "65596")::get))
        val refused = listOf(
            entries to "65537", entries to "0", entries to "-1", entries to "8k", entries to "", entries to "8192.0",
            bytes to "1073741825", bytes to "0", bytes to "-5", bytes to "64MiB", bytes to "",
        )
        for ((name, value) in refused) {
            val refusal = assertFailsWith<IllegalArgumentException>("$name=$value") { routeCapacity(mapOf(name to value)::get) }
            assertTrue(refusal.message.orEmpty().startsWith(name), refusal.message)
        }
    }

    @Test fun `a legacy allowance and a route allowance of one address are separate buckets`() {
        val limiter = RateLimiter(now::get, burst = 2)
        repeat(2) { assertTrue(limiter.allow(route)) }
        assertFalse(limiter.allow(route))
        repeat(2) { assertTrue(limiter.allowRoute(route)) }
        assertFalse(limiter.allowRoute(route))
        assertEquals(2, limiter.tracked())
    }

    @Test fun `a store written with the old figures opens unmigrated with the new ones, and its full route takes entry 257`() {
        val folder = Files.createTempDirectory("lazi-0245-compat-").toFile()
        val path = File(folder, "relay.db")
        try {
            // The store-wide figures earlier builds ran with: 4,096 entries and 256 MiB.
            SqliteMailbox.open(path, now::get, CustodySigner(serviceKey), maxEntriesTotal = 4_096, maxBytesTotal = 256L * 1024 * 1024).use { s ->
                provision(s)
                fill(s, route, 256)
                repeat(3) { assertIs<PublishResult.Accepted>(s.publish(legacyMailbox, "op-$it", frame(fill = it.toByte()))) }
            }
            val before = schemaOf(path)
            SqliteMailbox.open(path, now::get, CustodySigner(serviceKey)).use { s ->
                assertEquals(3, s.collect(legacyMailbox).size)
                var cursor: FeedCursor? = null
                var read = 0
                do {
                    val page = assertIs<DeviceFeed.Page>(s.readDeviceFeed(route, origin, readToken, cursor, emptySet()))
                    read += page.frames.size
                    cursor = page.cursor
                } while (page.more)
                assertEquals(256, read)
                fill(s, route, 1, from = 256)
                repeat(253) { assertIs<PublishResult.Accepted>(s.publish(legacyMailbox, "op-${it + 3}", frame(fill = it.toByte()))) }
                assertEquals(MailboxRejection.MAILBOX_FULL, assertIs<PublishResult.Refused>(s.publish(legacyMailbox, "op-full", frame())).reason)
            }
            assertEquals(before, schemaOf(path), "reopening with the new figures changed the schema or its version")
        } finally {
            check(folder.deleteRecursively())
        }
    }

    // --- R5: the community route checks the token before the method ------------

    @Test fun `the community route does not exist without the operator token, whatever the method`() {
        val operator = "o".repeat(40)
        store().use { s ->
            val server = MailboxService(s, registry = CommunityRegistry(s, now::get), operatorToken = operator)
            server.start()
            try {
                val base = "http://127.0.0.1:${server.boundPort}"
                val absent = send(base, "/admin/communities", "POST").answer()
                assertEquals(404, absent.status)
                for (method in listOf("GET", "PUT", "DELETE", "PATCH", "POST")) {
                    assertEquals(absent, send(base, "/admin/communities", method).answer(), "$method without a token")
                    assertEquals(absent, send(base, "/admin/communities", method, headers = mapOf("X-Lazi-Operator" to "x".repeat(40))).answer(), "$method with a wrong token")
                }
                for (method in listOf("GET", "PUT", "DELETE")) {
                    assertEquals(405, send(base, "/admin/communities", method, headers = mapOf("X-Lazi-Operator" to operator)).statusCode(), "$method with the token")
                }
                assertEquals(400, send(base, "/admin/communities", "POST", "{}".encodeToByteArray(), mapOf("X-Lazi-Operator" to operator)).statusCode())
            } finally {
                server.stop()
            }
        }
    }

    // --- R7: the packaged files leave registration off ------------------------

    @Test fun `the packaged service and container files leave registration off`() {
        for (name in listOf("deploy/lazi-relay.service", "deploy/Containerfile")) {
            val values = Regex("""LAZI_RELAY_REQUIRE_REGISTRATION=(\S+)""").findAll(File(name).readText()).map { it.groupValues[1] }.toList()
            assertTrue(values.isNotEmpty(), "$name names the registration setting")
            assertEquals(values.map { "false" }, values, name)
        }
    }

    // --- R8: what Android relies on -------------------------------------------

    @Test fun `a feed page says it is octet-stream, and an accepted or repeated write carries its signed expiry`() {
        provision(store()).use { s ->
            serve(s) { base ->
                val operation = operationId(1)
                val sealed = frame()
                val accepted = write(base, route, operation, sealed)
                assertEquals(201, accepted.statusCode())
                val expires = accepted.headers().allValues(MailboxProtocol.EXPIRES_HEADER)
                assertEquals(listOf((now.get() + 30L * 24 * 60 * 60).toString()), expires)
                val custody = assertIs<CustodyIntakeResult.Accepted>(CustodyIntake.inspect(
                    accepted.body(), accepted.header(MailboxProtocol.CUSTODY_HEADER), serviceKey.did, route, operation, sealed,
                ))
                assertEquals(custody.assertion.retentionExpiresAtSeconds.toString(), expires.single())

                val repeat = write(base, route, operation, sealed)
                assertEquals(200, repeat.statusCode())
                assertEquals(expires, repeat.headers().allValues(MailboxProtocol.EXPIRES_HEADER))

                val page = feed(base)
                assertEquals(200, page.statusCode())
                assertEquals(listOf("application/octet-stream"), page.headers().allValues("Content-Type"))
            }
        }
    }

    // --- Review of 6b071b9: only routes get the raise ----------------------------

    @Test fun `anonymous writes to many legacy addresses fill only their own figure, and a route still fills to its own`() {
        val community = RegisteredCommunity("community-1", issuer.did, address(100), now.get(), pendingMailboxId = address(101))
        provision(SqliteMailbox.inMemory(now::get, CustodySigner(serviceKey), maxEntriesPerRoute = 8, maxEntriesOutsideRoutes = 5)).use { s ->
            s.registerCommunity(community)
            serve(s) { base ->
                val legacy = (0 until 6).map { i -> legacyWrite(base, address(i), "op-$i", frame(fill = i.toByte())).statusCode() }
                assertEquals(List(5) { 201 } + 507, legacy, "anonymous writes to six legacy addresses")
                assertEquals(507, legacyWrite(base, address(0), "op-again", frame(fill = 7)).statusCode(), "a second entry in a legacy mailbox")
                assertEquals(507, legacyWrite(base, address(101), "op-0", frame()).statusCode(), "a community's pending mailbox")
                assertEquals(201, write(base, route, operationId(0), frame()).statusCode(), "a route write while everything else is full")
                val routed = (1 until 9).map { i -> write(base, route, operationId(i), frame(fill = i.toByte())).statusCode() }
                assertEquals(List(7) { 201 } + 507, routed, "the route fills to its own figure of 8")
                assertEquals(13, s.size())
            }
        }
    }

    @Test fun `anonymous legacy bytes fill only their own figure, and a route still fills to its own`() {
        val entry = 1_024
        val community = RegisteredCommunity("community-1", issuer.did, address(100), now.get(), pendingMailboxId = address(101))
        provision(SqliteMailbox.inMemory(
            now::get, CustodySigner(serviceKey), maxEntryBytes = entry, maxBytesPerRoute = 4L * entry, maxBytesOutsideRoutes = 3L * entry,
        )).use { s ->
            s.registerCommunity(community)
            serve(s) { base ->
                assertEquals(201, legacyWrite(base, address(101), "op-0", frame(entry)).statusCode(), "a community's pending mailbox counts too")
                val legacy = (0 until 3).map { i -> legacyWrite(base, address(i), "op-$i", frame(entry, fill = i.toByte())).statusCode() }
                assertEquals(listOf(201, 201, 507), legacy, "anonymous writes to three legacy addresses")
                assertEquals(507, legacyWrite(base, address(9), "op-small", frame()).statusCode(), "the smallest frame past the figure")
                val routed = (0 until 5).map { i -> write(base, route, operationId(i), frame(entry, fill = i.toByte())).statusCode() }
                assertEquals(List(4) { 201 } + 507, routed, "the route fills to its own figure of four entries' bytes")
            }
        }
    }

    @Test fun `with the defaults, legacy and pending mailboxes together stop at 4,096 entries and a route write is still accepted`() {
        assertEquals(4_096, SqliteMailbox.MAX_ENTRIES_OUTSIDE_ROUTES)
        assertEquals(256L * 1024 * 1024, SqliteMailbox.MAX_BYTES_OUTSIDE_ROUTES)
        val signer = CustodySigner(serviceKey)
        val refused = listOf(
            "maxEntriesOutsideRoutes" to { SqliteMailbox.inMemory(now::get, signer, maxEntriesOutsideRoutes = 0) },
            "maxEntriesOutsideRoutes" to { SqliteMailbox.inMemory(now::get, signer, maxEntriesOutsideRoutes = 65_537) },
            "maxBytesOutsideRoutes" to { SqliteMailbox.inMemory(now::get, signer, maxBytesOutsideRoutes = 65_595) },
            "maxBytesOutsideRoutes" to { SqliteMailbox.inMemory(now::get, signer, maxBytesOutsideRoutes = SqliteMailbox.MAX_BYTES_TOTAL + 1) },
        )
        for ((name, open) in refused) {
            val refusal = assertFailsWith<IllegalArgumentException>(name) { open() }
            assertTrue(name in refusal.message.orEmpty(), "the refusal names $name: ${refusal.message}")
        }
        provision(store()).use { s ->
            for (i in 0 until 4_096) {
                assertIs<PublishResult.Accepted>(s.publish(address(i / 256), "op-$i", frame(fill = i.toByte())), "legacy entry ${i + 1}")
            }
            assertEquals(MailboxRejection.STORE_FULL, assertIs<PublishResult.Refused>(s.publish(address(16), "op-0", frame())).reason)
            fill(s, route, 1)
            assertEquals(4_097, s.size())
        }
    }

    @Test fun `a route's byte figure is at least one maximum entry, in its setting and in the store`() {
        val bytes = "LAZI_RELAY_ROUTE_MAX_BYTES"
        assertEquals(RouteCapacity(8_192, 65_596), routeCapacity(mapOf(bytes to "65596")::get))
        for (value in listOf("1", "65595")) {
            val refusal = assertFailsWith<IllegalArgumentException>("$bytes=$value") { routeCapacity(mapOf(bytes to value)::get) }
            assertTrue(refusal.message.orEmpty().startsWith(bytes), refusal.message)
            assertTrue("65596" in refusal.message.orEmpty(), "the refusal names the floor: ${refusal.message}")
        }
        val signer = CustodySigner(serviceKey)
        val below = assertFailsWith<IllegalArgumentException> { SqliteMailbox.inMemory(now::get, signer, maxBytesPerRoute = 65_595) }
        assertTrue("maxBytesPerRoute" in below.message.orEmpty(), below.message)
        assertFailsWith<IllegalArgumentException> { SqliteMailbox.inMemory(now::get, signer, maxEntryBytes = 1_024, maxBytesPerRoute = 1_023) }
        SqliteMailbox.inMemory(now::get, signer, maxBytesPerRoute = 65_596).close()
        SqliteMailbox.inMemory(now::get, signer, maxEntryBytes = 1_024, maxBytesPerRoute = 1_024).close()
    }

    @Test fun `route entries are not counted against the entry figure outside the routes, and that figure frees as its entries expire`() {
        provision(SqliteMailbox.inMemory(now::get, CustodySigner(serviceKey), maxEntriesOutsideRoutes = 5)).use { s ->
            serve(s) { base ->
                for (round in 0 until 2) {
                    repeat(20) { assertIs<PublishResult.Accepted>(deviceWrite(s, route, operationId(it), frame(fill = it.toByte())), "round $round, route entry ${it + 1}") }
                    val legacy = (0 until 6).map { i -> legacyWrite(base, address(10 * round + i), "op-$i", frame(fill = i.toByte())).statusCode() }
                    assertEquals(List(5) { 201 } + 507, legacy, "round $round: legacy writes after a route of 20 entries, with 5 allowed outside the routes")
                    assertEquals(200, legacyWrite(base, address(10 * round), "op-0", frame(fill = 0)).statusCode(), "round $round: a repeat at the full figure")
                    // Every entry expires; the next round starts from an empty store.
                    now.addAndGet(30L * 24 * 60 * 60)
                }
            }
        }
    }

    @Test fun `route entries are not counted against the byte figure outside the routes, and that figure frees as its entries expire`() {
        val entry = 1_024
        provision(SqliteMailbox.inMemory(now::get, CustodySigner(serviceKey), maxEntryBytes = entry, maxBytesOutsideRoutes = 3L * entry)).use { s ->
            serve(s) { base ->
                for (round in 0 until 2) {
                    repeat(10) { assertIs<PublishResult.Accepted>(deviceWrite(s, route, operationId(it), frame(entry, fill = it.toByte())), "round $round, route entry ${it + 1}") }
                    val legacy = (0 until 4).map { i -> legacyWrite(base, address(10 * round + i), "op-$i", frame(entry, fill = i.toByte())).statusCode() }
                    assertEquals(listOf(201, 201, 201, 507), legacy, "round $round: legacy writes after a route of ten entries' bytes, with three allowed outside the routes")
                    assertEquals(200, legacyWrite(base, address(10 * round), "op-0", frame(entry, fill = 0)).statusCode(), "round $round: a repeat at the full figure")
                    now.addAndGet(30L * 24 * 60 * 60)
                }
            }
        }
    }

    @Test fun `a legacy write counts the entries outside the routes only once the store's own count reaches their figure`() {
        val spy = QuerySpy(JdbcSqliteDriver(JdbcSqliteDriver.IN_MEMORY))
        MailboxDatabase.Schema.create(spy)
        provision(SqliteMailbox(now::get, spy, CustodySigner(serviceKey), maxEntriesOutsideRoutes = 5)).use { s ->
            fun counted(write: () -> PublishResult): Pair<PublishResult, Boolean> {
                val before = spy.runs(OUTSIDE_COUNT)
                return write() to (spy.runs(OUTSIDE_COUNT) > before)
            }
            val routed = (0 until 3).map { i -> counted { deviceWrite(s, route, operationId(i), frame(fill = i.toByte())) } }
            assertEquals(List(3) { true to false }, routed.map { (it.first is PublishResult.Accepted) to it.second }, "route writes: accepted, and whether the count ran")
            // Before each legacy write the store holds 3, 4, 5, 6, 7, 8 entries; the figure outside the routes is 5.
            val legacy = (0 until 6).map { i -> counted { s.publish(address(i), "op-$i", frame(fill = i.toByte())) } }
            assertEquals(listOf(false, false, true, true, true, true), legacy.map { it.second }, "legacy writes that ran the exact count")
            assertEquals(List(5) { true } + false, legacy.map { it.first is PublishResult.Accepted }, "legacy writes accepted")
            assertEquals(MailboxRejection.STORE_FULL, assertIs<PublishResult.Refused>(legacy.last().first).reason)

            val sql = spy.outsideCounts.single()
            val plan = spy.plan(sql)
            println("EXPLAIN QUERY PLAN $sql\n${plan.joinToString("\n")}")
            assertTrue(plan.single().startsWith("SCAN mailbox_entry USING COVERING INDEX mailbox_entry_feed_"), "the exact count scans the table: $plan")
        }
    }

    @Test fun `every byte figure refuses at the entry a full sum refuses, and its sum runs only once the count cannot prove room`() {
        val bound = 1_024
        val signer = CustodySigner(serviceKey)
        val failures = mutableListOf<String>()
        val table = mutableListOf("| figure | entry size | refused at | sums run |", "| --- | --- | --- | --- |")
        for (size in listOf(bound, 61)) {
            // The store's own figure, reached by route writes after one legacy entry.
            failures += boundary(table, "store", STORE, size, bound, figure = 8L * bound, held = 1, expected = MailboxRejection.STORE_BYTES_FULL,
                open = { SqliteMailbox(now::get, it, signer, maxEntryBytes = bound, maxBytesPerMailbox = 4L * bound, maxBytesTotal = 8L * bound) },
                prepare = { assertIs<PublishResult.Accepted>(it.publish(legacyMailbox, "op-held", frame(size))) },
            ) { s, i -> deviceWrite(s, route, operationId(i), frame(size, fill = i.toByte())) }
            failures += boundary(table, "route", MAILBOX, size, bound, figure = 4L * bound, held = 0, expected = MailboxRejection.MAILBOX_BYTES_FULL,
                open = { SqliteMailbox(now::get, it, signer, maxEntryBytes = bound, maxBytesPerRoute = 4L * bound) },
            ) { s, i -> deviceWrite(s, route, operationId(i), frame(size, fill = i.toByte())) }
            failures += boundary(table, "outside routes", OUTSIDE, size, bound, figure = 4L * bound, held = 0, expected = MailboxRejection.STORE_BYTES_FULL,
                open = { SqliteMailbox(now::get, it, signer, maxEntryBytes = bound, maxBytesOutsideRoutes = 4L * bound) },
            ) { s, i -> s.publish(address(i), "op-$i", frame(size, fill = i.toByte())) }
            failures += boundary(table, "legacy mailbox", MAILBOX, size, bound, figure = 4L * bound, held = 0, expected = MailboxRejection.MAILBOX_BYTES_FULL,
                open = { SqliteMailbox(now::get, it, signer, maxEntryBytes = bound, maxBytesPerMailbox = 4L * bound) },
            ) { s, i -> s.publish(legacyMailbox, "op-$i", frame(size, fill = i.toByte())) }
        }
        println(table.joinToString("\n"))
        assertEquals(emptyList(), failures, table.joinToString("\n"))
    }

    @Test fun `a store reopened with a smaller maximum entry still sums the larger entries it holds`() {
        val folder = Files.createTempDirectory("lazi-0245-bound-").toFile()
        val path = File(folder, "relay.db")
        try {
            SqliteMailbox.open(path, now::get, CustodySigner(serviceKey), maxEntryBytes = 4_096, maxBytesPerMailbox = 8_192).use { s ->
                repeat(2) { assertIs<PublishResult.Accepted>(s.publish(legacyMailbox, "op-$it", frame(4_096, fill = it.toByte()))) }
            }
            SqliteMailbox.open(
                path, now::get, CustodySigner(serviceKey), maxEntryBytes = 1_024, maxBytesPerMailbox = 8_192, maxBytesTotal = 8_192,
            ).use { s ->
                provision(s)
                assertEquals(MailboxRejection.MAILBOX_BYTES_FULL, assertIs<PublishResult.Refused>(s.publish(legacyMailbox, "op-2", frame(1_024))).reason)
                assertEquals(MailboxRejection.STORE_BYTES_FULL, assertIs<PublishResult.Refused>(s.publish(address(0), "op-0", frame(1_024))).reason)
                assertEquals(MailboxRejection.STORE_BYTES_FULL, assertIs<PublishResult.Refused>(deviceWrite(s, route, operationId(0), frame(1_024))).reason)
                assertEquals(2, s.size())
            }
        } finally {
            check(folder.deleteRecursively())
        }
    }

    @Test fun `anonymous traffic on the protected profile keys no allowance at all`() {
        val limiter = RateLimiter(now::get)
        provision(store()).use { s ->
            serve(s, limiter) { base ->
                val sealed = frame()
                val fields = registration(route, "3".repeat(32), newcomer.did)
                val answers = listOf(
                    "read, no token" to feed(base, token = null),
                    "read, a token of another route" to feed(base, token = wrongToken),
                    "read, a token of no route" to feed(base, token = hex.formatHex(seed(63))),
                    "read, unknown route" to send(base, "/r/1/m/$unknownRoute", headers = mapOf("Authorization" to "Bearer $readToken", "X-Lazi-Service" to serviceKey.did)),
                    "write, unsigned" to send(base, "/r/1/m/$route", "PUT", sealed, signedHeaders(route, operationId(1), sealed) - "Signature-Input" - "Signature"),
                    "write, a stranger's signature" to send(base, "/r/1/m/$route", "PUT", sealed, signedHeaders(route, operationId(2), sealed, signer = stranger)),
                    "write, an unregistered key" to send(base, "/r/1/m/$route", "PUT", sealed, signedHeaders(route, operationId(3), sealed, key = "2".repeat(32))),
                    "write, unknown route" to send(base, "/r/1/m/$unknownRoute", "PUT", sealed, signedHeaders(unknownRoute, operationId(4), sealed, signer = stranger)),
                    "enrollment, unsigned" to send(base, "/r/1/writers", "POST", RelayEnrollment.canonical(fields), mapOf("Content-Type" to "application/json")),
                    "enrollment, a resident's signature" to register(base, fields, signer = resident),
                ).map { (name, answer) -> name to answer.statusCode() }
                assertEquals(answers.map { (name, _) -> name to 401 }, answers)
                assertEquals(0, limiter.tracked(), "an unauthenticated request keyed an allowance")
                assertEquals(200, feed(base).statusCode())
                assertEquals(1, limiter.tracked(), "the authenticated read keys its route's allowance")
            }
        }
    }

    @Test fun `a feed read of an unknown route and of a known route with a wrong token get the same answer`() {
        provision(store()).use { s ->
            serve(s, RateLimiter(now::get)) { base ->
                fun read(target: String, token: String?) = send(base, "/r/1/m/$target", headers = buildMap {
                    token?.let { put("Authorization", "Bearer $it") }
                    put("X-Lazi-Service", serviceKey.did)
                }).answer()
                val refused = read(route, wrongToken)
                assertEquals(401, refused.status)
                assertEquals(refused, read(route, hex.formatHex(seed(63))), "a token of no route")
                assertEquals(refused, read(unknownRoute, wrongToken), "an unknown route, a token of another route")
                assertEquals(refused, read(unknownRoute, readToken), "an unknown route, the building's own token")
                assertEquals(refused, read(unknownRoute, hex.formatHex(seed(63))), "an unknown route, a token of no route")
                assertEquals(read(route, null), read(unknownRoute, null), "no token at all")
            }
        }
    }

    @Test fun `the store's own figures answer 507 to a route write`() {
        val signer = CustodySigner(serviceKey)
        provision(SqliteMailbox.inMemory(now::get, signer, maxEntriesPerMailbox = 4, maxEntriesTotal = 6)).use { s ->
            repeat(3) { assertIs<PublishResult.Accepted>(s.publish(address(it), "op-0", frame(fill = it.toByte()))) }
            fill(s, route, 3)
            serve(s) { base ->
                assertEquals(507, write(base, route, operationId(3), frame(fill = 9)).statusCode(), "a route of 3 of its 6 entries in a store of 6")
            }
        }
        val entry = 1_024
        provision(SqliteMailbox.inMemory(now::get, signer, maxEntryBytes = entry, maxBytesPerMailbox = 2L * entry, maxBytesTotal = 4L * entry)).use { s ->
            repeat(2) { assertIs<PublishResult.Accepted>(s.publish(address(it), "op-0", frame(entry, fill = it.toByte()))) }
            repeat(2) { assertIs<PublishResult.Accepted>(deviceWrite(s, route, operationId(it), frame(entry, fill = it.toByte()))) }
            serve(s) { base ->
                assertEquals(507, write(base, route, operationId(2), frame(entry, fill = 9)).statusCode(), "a route at half its bytes in a full store")
            }
        }
    }

    @Test fun `a legacy mailbox's byte figure answers 507 over HTTP`() {
        val entry = 1_024
        SqliteMailbox.inMemory(now::get, CustodySigner(serviceKey), maxEntryBytes = entry, maxBytesPerMailbox = 3L * entry).use { s ->
            serve(s) { base ->
                val answers = (0 until 4).map { legacyWrite(base, legacyMailbox, "op-$it", frame(entry, fill = it.toByte())).statusCode() }
                assertEquals(List(3) { 201 } + 507, answers)
                assertEquals(201, legacyWrite(base, address(9), "op-0", frame(entry)).statusCode(), "another mailbox has its own figure")
            }
        }
    }

    // --- fixture ---------------------------------------------------------------

    private fun store(): SqliteMailbox = SqliteMailbox.inMemory(now::get, CustodySigner(serviceKey))

    /** A legacy address that is never one of the routes or the legacy mailbox above. */
    private fun address(index: Int): String = "%032x".format(0x1000 + index)

    private fun legacyWrite(base: String, address: String, operation: String, bytes: ByteArray) =
        send(base, "/m/$address", "PUT", bytes, mapOf(MailboxProtocol.OPERATION_HEADER to operation))

    /** One entry written to a route directly through the store, signed as a phone signs it. */
    private fun deviceWrite(store: SqliteMailbox, target: String, operation: String, bytes: ByteArray): PublishResult {
        val headers = signedHeaders(target, operation, bytes)
        val proof = assertNotNull(DeviceWrite.parse(
            origin, "/r/1/m/$target", headers.getValue("Content-Digest"), serviceKey.did, operation,
            headers.getValue("Signature-Input"), headers.getValue("Signature"),
        ))
        return store.publishFromDevice(target, operation, bytes, proof)
    }

    /**
     * Counts the byte sums a store runs, by what each one sums, and its exact counts of the entries
     * outside the routes, whose SQL it keeps for the query plan.
     */
    private class QuerySpy(private val database: SqlDriver) : SqlDriver by database {
        private val runs = mutableMapOf<String, Int>()
        val outsideCounts = mutableSetOf<String>()

        fun runs(kind: String): Int = runs[kind] ?: 0

        fun plan(sql: String): List<String> = database.executeQuery(null, "EXPLAIN QUERY PLAN $sql", { cursor ->
            QueryResult.Value(buildList { while (cursor.next().value) add(cursor.getString(3).orEmpty()) })
        }, 0).value

        override fun <R> executeQuery(
            identifier: Int?, sql: String, mapper: (SqlCursor) -> QueryResult<R>, parameters: Int,
            binders: (SqlPreparedStatement.() -> Unit)?,
        ): QueryResult<R> {
            if ("SUM(LENGTH(bytes))" in sql) {
                val kind = when {
                    "feed_position IS NULL" in sql -> OUTSIDE
                    "mailbox_id" in sql -> MAILBOX
                    else -> STORE
                }
                runs[kind] = runs(kind) + 1
            } else if ("COUNT(*)" in sql && "feed_position IS" in sql) {
                outsideCounts += sql
                runs[OUTSIDE_COUNT] = runs(OUTSIDE_COUNT) + 1
            }
            return database.executeQuery(identifier, sql, mapper, parameters, binders)
        }
    }

    /**
     * Writes [size]-byte entries until the first refusal on a store whose byte sums are counted. A full
     * sum refuses after exactly `figure / size - held` entries. The sum of [kind] must run on a write
     * exactly when `count × bound + size` passes the figure, `count` being the entries already held
     * against it. Returns what differs.
     */
    private fun boundary(
        table: MutableList<String>, name: String, kind: String, size: Int, bound: Int, figure: Long, held: Int,
        expected: MailboxRejection, open: (SqlDriver) -> SqliteMailbox, prepare: (SqliteMailbox) -> Unit = {},
        write: (SqliteMailbox, Int) -> PublishResult,
    ): List<String> {
        val sums = QuerySpy(JdbcSqliteDriver(JdbcSqliteDriver.IN_MEMORY))
        MailboxDatabase.Schema.create(sums)
        val expectedAccepted = (figure / size - held).toInt()
        val expectedRan = List(expectedAccepted + 1) { (held + it).toLong() * bound + size > figure }
        return provision(open(sums)).use { s ->
            prepare(s)
            val ran = mutableListOf<Boolean>()
            var refusal: MailboxRejection? = null
            while (refusal == null && ran.size <= expectedAccepted + 1) {
                val before = sums.runs(kind)
                val result = write(s, ran.size)
                ran += sums.runs(kind) > before
                refusal = (result as? PublishResult.Refused)?.reason
            }
            table += "| $name | $size | ${ran.size} ($refusal) | ${ran.count { it }} of ${ran.size} writes |"
            buildList {
                if (ran.size != expectedAccepted + 1 || refusal != expected) {
                    add("$name, $size-byte entries: refused write ${ran.size} with $refusal; a full sum refuses write ${expectedAccepted + 1} with $expected")
                }
                if (ran != expectedRan) {
                    add("$name, $size-byte entries: the $kind sum ran on ${ran.count { it }} writes, first at ${ran.indexOf(true) + 1}; " +
                        "expected ${expectedRan.count { it }}, first at ${expectedRan.indexOf(true) + 1}")
                }
            }
        }
    }

    private companion object {
        const val STORE = "store"
        const val MAILBOX = "mailbox"
        const val OUTSIDE = "outside routes"
        const val OUTSIDE_COUNT = "exact count outside routes"
    }

    /** Two buildings' routes as the operator seeds them, and one writer of the first as its issuer registers it. */
    private fun provision(store: SqliteMailbox): SqliteMailbox {
        assertTrue(store.provisionDeviceRoute(DeviceRoute(building, route, issuer.did, origin, serviceKey.did), readVerifier(readToken)))
        assertTrue(store.provisionDeviceRoute(DeviceRoute("building-2", neighbourRoute, issuer.did, origin, serviceKey.did), readVerifier(wrongToken)))
        val fields = registration(route, keyId, writer.did)
        assertEquals(201, store.registerDeviceWriter(fields, RelayEnrollment.sign(fields, issuer), origin))
        return store
    }

    private fun serve(store: SqliteMailbox, limiter: RateLimiter? = null, block: (String) -> Unit) {
        val server = MailboxService(store, limiter = limiter, deviceOrigin = origin)
        server.start()
        try {
            block("http://127.0.0.1:${server.boundPort}")
        } finally {
            server.stop()
        }
    }

    private fun registration(target: String, key: String, writerDid: String, place: String = building) = mapOf(
        "typ" to RelayEnrollment.REGISTRATION, "building" to place, "origin" to origin, "service" to serviceKey.did,
        "route" to target, "keyId" to key, "writer" to writerDid, "expires" to (now.get() + 1_800).toString(),
    )

    /** Fills a route directly through the store, each entry signed as a phone signs it. */
    private fun fill(store: SqliteMailbox, target: String, count: Int, from: Int = 0) {
        repeat(count) { i ->
            val operation = operationId(from + i)
            val bytes = frame(fill = (from + i).toByte())
            val headers = signedHeaders(target, operation, bytes)
            val proof = assertNotNull(DeviceWrite.parse(
                origin, "/r/1/m/$target", headers.getValue("Content-Digest"), serviceKey.did, operation,
                headers.getValue("Signature-Input"), headers.getValue("Signature"),
            ))
            assertIs<PublishResult.Accepted>(store.publishFromDevice(target, operation, bytes, proof), "route entry ${from + i + 1}")
        }
    }

    private fun signedHeaders(
        target: String, operation: String, bytes: ByteArray, signer: ByteArray = seed(43), key: String = keyId,
        created: Long = now.get(),
    ): Map<String, String> {
        val digest = "sha-256=:${Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(bytes))}:"
        val covered = """("@method" "@target-uri" "content-type" "content-digest" "x-lazi-service" "x-lazi-operation")"""
        val params = "$covered;created=$created;expires=${created + 300};keyid=\"$key\";alg=\"ed25519\";tag=\"lazi-write-v1\""
        val signatureBase = listOf(
            "\"@method\": PUT", "\"@target-uri\": $origin/r/1/m/$target", "\"content-type\": application/octet-stream",
            "\"content-digest\": $digest", "\"x-lazi-service\": ${serviceKey.did}", "\"x-lazi-operation\": $operation",
            "\"@signature-params\": $params",
        ).joinToString("\n")
        val signature = Signature.getInstance("Ed25519").run {
            val encoded = hex.parseHex("302e020100300506032b657004220420") + signer
            initSign(KeyFactory.getInstance("Ed25519").generatePrivate(PKCS8EncodedKeySpec(encoded)))
            update(signatureBase.encodeToByteArray())
            Base64.getEncoder().encodeToString(sign())
        }
        return mapOf(
            "Content-Type" to "application/octet-stream", "Content-Digest" to digest, "X-Lazi-Service" to serviceKey.did,
            "X-Lazi-Operation" to operation, "Signature-Input" to "lazi=$params", "Signature" to "lazi=:$signature:",
        )
    }

    private fun write(base: String, target: String, operation: String, bytes: ByteArray) =
        send(base, "/r/1/m/$target", "PUT", bytes, signedHeaders(target, operation, bytes))

    private fun register(base: String, fields: Map<String, String>, signer: HouseholdKey = issuer) =
        send(base, "/r/1/writers", "POST", RelayEnrollment.canonical(fields), mapOf(
            "Content-Type" to "application/json", "X-Lazi-Issuer-Signature" to RelayEnrollment.sign(fields, signer),
        ))

    private fun feed(base: String, token: String? = readToken, etag: String? = null) =
        send(base, "/r/1/m/$route", headers = buildMap {
            token?.let { put("Authorization", "Bearer $it") }
            put("X-Lazi-Service", serviceKey.did)
            etag?.let { put("If-None-Match", it) }
        })

    private fun send(
        base: String, path: String, method: String = "GET", bytes: ByteArray = ByteArray(0),
        headers: Map<String, String> = emptyMap(),
    ): HttpResponse<ByteArray> {
        val builder = HttpRequest.newBuilder(URI("$base$path")).method(method, HttpRequest.BodyPublishers.ofByteArray(bytes))
        for ((name, value) in headers) builder.header(name, value)
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofByteArray())
    }

    private fun operationId(index: Int): String {
        val time = "%012x".format(now.get() * 1000)
        return "${time.take(8)}-${time.drop(8)}-7abc-8def-${"%012x".format(index)}"
    }

    /** Everything a caller sees but the date. */
    private data class Answer(val status: Int, val headers: Map<String, List<String>>, val body: String)

    private fun HttpResponse<ByteArray>.answer() = Answer(
        statusCode(),
        headers().map().filterKeys { !it.equals("date", ignoreCase = true) && !it.startsWith(":") }
            .mapKeys { it.key.lowercase() }.toSortedMap(),
        hex.formatHex(body()),
    )

    private fun HttpResponse<ByteArray>.header(name: String): String = headers().firstValue(name).orElseThrow()

    private fun schemaOf(path: File): List<String> =
        DriverManager.getConnection("jdbc:sqlite:${path.absolutePath}").use { connection ->
            connection.createStatement().use { statement ->
                val version = statement.executeQuery("PRAGMA user_version").use { it.next(); it.getLong(1) }
                val objects = statement.executeQuery("SELECT type, name, sql FROM sqlite_master ORDER BY type, name").use { rows ->
                    buildList { while (rows.next()) add("${rows.getString(1)} ${rows.getString(2)}: ${rows.getString(3)}") }
                }
                listOf("user_version $version") + objects
            }
        }

    private fun seed(fill: Int): ByteArray = ByteArray(32) { fill.toByte() }
}
