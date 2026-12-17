package ro.asistentlocatar.node

import app.cash.sqldelight.db.QueryResult
import app.cash.sqldelight.db.SqlCursor
import app.cash.sqldelight.db.SqlDriver
import app.cash.sqldelight.db.SqlPreparedStatement
import app.cash.sqldelight.driver.jdbc.sqlite.JdbcSqliteDriver
import ro.asistentlocatar.core.port.MailboxProtocol
import ro.asistentlocatar.node.db.MailboxDatabase
import ro.asistentlocatar.signing.AdmissionIssuer
import ro.asistentlocatar.signing.HouseholdKey
import ro.asistentlocatar.signing.admissionMessage
import ro.asistentlocatar.signing.blind
import ro.asistentlocatar.signing.unblind
import java.io.File
import java.net.HttpURLConnection
import java.net.URI
import java.sql.DriverManager
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class RelayHardening0205Test {
    private val signer = CustodySigner(HouseholdKey.fromSeed(ByteArray(32) { 11 }))
    private val issuerDid = "did:key:z6MkkcZGVeYS1idCaC9obR77Mx6nNCxUjckeAowX2wuWFi8T"
    private val mainMailbox = "11223344556677889900aabbccddeeff"
    private val pendingMailbox = "ffeeddccbbaa00998877665544332211"
    private val strangerMailbox = "abcdef0123456789abcdef0123456789"
    private val operatorToken = "operator-secret-token-at-least-32-chars"

    @Test
    fun matchingConditionalPollSkipsCiphertextReads() {
        val database = JdbcSqliteDriver(JdbcSqliteDriver.IN_MEMORY)
        val reads = AtomicLong()
        val driver = object : SqlDriver by database {
            override fun <R> executeQuery(
                identifier: Int?, sql: String, mapper: (SqlCursor) -> QueryResult<R>,
                parameters: Int, binders: (SqlPreparedStatement.() -> Unit)?,
            ): QueryResult<R> = database.executeQuery(identifier, sql, { cursor ->
                mapper(object : SqlCursor by cursor {
                    override fun getBytes(index: Int): ByteArray? {
                        reads.incrementAndGet()
                        return cursor.getBytes(index)
                    }
                })
            }, parameters, binders)
        }
        MailboxDatabase.Schema.create(driver)
        SqliteMailbox({ 100L }, driver, signer).use { store ->
            assertTrue(store.publish(mainMailbox, "op-1", frame(64)) is PublishResult.Accepted)
            assertTrue(store.publish(mainMailbox, "op-2", frame(64, fill = 2)) is PublishResult.Accepted)
            val service = MailboxService(store)
            service.start()
            try {
                for ((suffix, expectedReads) in listOf("" to 2L, "?since=1" to 1L)) {
                    val url = "http://127.0.0.1:${service.boundPort}/m/$mainMailbox$suffix"
                    reads.set(0)
                    val full = httpGet(url)
                    assertEquals(200, full.code)
                    assertEquals(expectedReads, reads.get(), "changed response reads the requested ciphertexts")
                    val etag = assertNotNull(full.header("ETag"))
                    reads.set(0)
                    val match = httpGet(url, ifNoneMatch = "\"other,tag\", W/$etag")
                    assertEquals(304, match.code)
                    assertEquals(etag, match.header("ETag"))
                    assertEquals(full.header("X-Lazi-Log-Head"), match.header("X-Lazi-Log-Head"))
                    assertTrue(match.body.isEmpty())
                    assertEquals(0L, reads.get(), "unchanged feed must not materialize ciphertext")
                    val stale = httpGet(url, ifNoneMatch = "\"different,*,tag\"")
                    assertEquals(200, stale.code)
                    assertTrue(full.body.contentEquals(stale.body))
                    assertEquals(etag, stale.header("ETag"))
                    assertEquals(expectedReads, reads.get(), "a conditional miss returns the requested ciphertexts")
                }
            } finally {
                service.stop()
            }
        }
    }

    private fun mintToken(issuer: AdmissionIssuer, epoch: Long, communityId: String, nonceSeed: Int): String {
        val message = admissionMessage(epoch, communityId, ByteArray(32) { (it + nonceSeed).toByte() })
        val held = blind(issuer.publicKey, message)
        val sig = unblind(issuer.publicKey, held, issuer.signBlinded(held.blinded))
        return encodeAdmission(message, sig)
    }

    @Test
    fun `idempotent PUT retry returns 200 without re-spending permit and rejected PUTs never burn permit`() {
        val now = 1_700_000_000L
        val epoch = now / 86_400
        val issuer = AdmissionIssuer.generate()
        SqliteMailbox.inMemory(
            { now },
            signer,
            maxEntryBytes = 4_096,
            maxEntriesPerMailbox = 2,
        ).use { store ->
            val registry = CommunityRegistry(store, { now })
            registry.register(
                communityId = "demo0205",
                issuerDid = issuerDid,
                mailboxId = mainMailbox,
                admissionModulus = issuer.publicKey.modulusText(),
                admissionExponent = issuer.publicKey.exponentText(),
            )
            val service = MailboxService(store, registry = registry, operatorToken = operatorToken)
            service.start()
            try {
                val base = "http://127.0.0.1:${service.boundPort}"
                val body1 = frame(64, fill = 1)
                val body2 = frame(64, fill = 2)
                val body3 = frame(64, fill = 3)

                // 1) Unsealed body (422) MUST NOT burn permit t1.
                val t1 = mintToken(issuer, epoch, "demo0205", 1)
                val r422 = httpPut("$base/m/$mainMailbox", "not-a-sealed-frame".encodeToByteArray(), "op-1", t1)
                assertEquals(422, r422.code)

                // Same permit t1 MUST now succeed on a valid frame!
                val r201 = httpPut("$base/m/$mainMailbox", body1, "op-1", t1)
                assertEquals(201, r201.code)
                val originalCustody = assertNotNull(r201.header(MailboxProtocol.CUSTODY_HEADER))

                // 2) Idempotent retry with SAME operationId + SAME bytes returns 200 with SAME custody
                //    even when re-presenting the same permit t1 (or a fresh permit t2, which must stay unspent!).
                val retrySameToken = httpPut("$base/m/$mainMailbox", body1, "op-1", t1)
                assertEquals(200, retrySameToken.code)
                assertEquals(originalCustody, retrySameToken.header(MailboxProtocol.CUSTODY_HEADER))

                val t2 = mintToken(issuer, epoch, "demo0205", 2)
                val retryFreshToken = httpPut("$base/m/$mainMailbox", body1, "op-1", t2)
                assertEquals(200, retryFreshToken.code)

                // 3) Digest conflict (409) MUST NOT burn permit t2!
                val r409 = httpPut("$base/m/$mainMailbox", body2, "op-1", t2)
                assertEquals(409, r409.code)

                // Permit t2 is STILL unspent and succeeds on op-2!
                val r201Second = httpPut("$base/m/$mainMailbox", body2, "op-2", t2)
                assertEquals(201, r201Second.code)

                // 4) Quota full (507) MUST NOT burn permit t3!
                val t3 = mintToken(issuer, epoch, "demo0205", 3)
                val r507 = httpPut("$base/m/$mainMailbox", body3, "op-3", t3)
                assertEquals(507, r507.code)

                // Even after 507, t3 is NOT in admission_spent.
                assertEquals(
                    2,
                    store.collect(mainMailbox).size,
                    "only the two committed messages should exist",
                )
            } finally {
                service.stop()
            }
        }
    }

    @Test
    fun `concurrent replay of same blind permit on distinct operations admits exactly one`() {
        val now = 1_700_000_000L
        val epoch = now / 86_400
        val issuer = AdmissionIssuer.generate()
        SqliteMailbox.inMemory({ now }, signer).use { store ->
            val registry = CommunityRegistry(store, { now })
            registry.register(
                communityId = "demo-race",
                issuerDid = issuerDid,
                mailboxId = mainMailbox,
                admissionModulus = issuer.publicKey.modulusText(),
                admissionExponent = issuer.publicKey.exponentText(),
            )
            val service = MailboxService(store, workers = 4, registry = registry, operatorToken = operatorToken)
            service.start()
            val pool = Executors.newFixedThreadPool(2)
            try {
                val base = "http://127.0.0.1:${service.boundPort}"
                val token = mintToken(issuer, epoch, "demo-race", 42)
                val startGate = CountDownLatch(1)
                val ready = CountDownLatch(2)
                val f1 = pool.submit<HttpResp> {
                    ready.countDown()
                    startGate.await()
                    httpPut("$base/m/$mainMailbox", frame(64, fill = 1), "op-race-a", token)
                }
                val f2 = pool.submit<HttpResp> {
                    ready.countDown()
                    startGate.await()
                    httpPut("$base/m/$mainMailbox", frame(64, fill = 2), "op-race-b", token)
                }
                ready.await()
                startGate.countDown()
                val res = listOf(f1.get(), f2.get()).sortedBy { it.code }
                assertEquals(listOf(201, 423), res.map { it.code })
                assertEquals("spent", res[1].header(MailboxProtocol.REFUSAL_HEADER))
            } finally {
                pool.shutdownNow()
                service.stop()
            }
        }
    }

    @Test
    fun `GET is read-only, supports ETag 304 and since cursor, and periodic sweep cleans expired rows and spent tokens`() {
        val clock = AtomicLong(1_700_000_000L)
        val dir = File.createTempFile("lazi-0205-ro-", "").apply { delete(); mkdirs() }
        val dbFile = File(dir, "mailbox.db")
        try {
            SqliteMailbox.open(dbFile, { clock.get() }, signer, retentionSeconds = 60).use { store ->
                val service = MailboxService(store)
                service.start()
                try {
                    val base = "http://127.0.0.1:${service.boundPort}"

                    // Empty mailbox -> ETag "empty", X-Lazi-Log-Head: 0, 304 on If-None-Match.
                    val emptyResp = httpGet("$base/m/$mainMailbox")
                    assertEquals(200, emptyResp.code)
                    assertEquals("\"empty\"", emptyResp.header("ETag"))
                    assertEquals("0", emptyResp.header("X-Lazi-Log-Head"))
                    val empty304 = httpGet("$base/m/$mainMailbox", ifNoneMatch = "\"empty\"")
                    assertEquals(304, empty304.code)
                    assertTrue(empty304.body.isEmpty())

                    // Publish 2 frames.
                    assertEquals(201, httpPut("$base/m/$mainMailbox", frame(64, fill = 1), "op-a", null).code)
                    assertEquals(201, httpPut("$base/m/$mainMailbox", frame(64, fill = 2), "op-b", null).code)

                    val full = httpGet("$base/m/$mainMailbox")
                    assertEquals(200, full.code)
                    val etag1 = assertNotNull(full.header("ETag"))
                    assertNotEquals("\"empty\"", etag1)
                    val head1 = assertNotNull(full.header("X-Lazi-Log-Head")).toLong()
                    assertEquals(2, MailboxFraming.decode(full.body)?.size)

                    // Conditional 304.
                    val notMod = httpGet("$base/m/$mainMailbox", ifNoneMatch = etag1)
                    assertEquals(304, notMod.code)
                    assertTrue(notMod.body.isEmpty())

                    // Publish a 3rd frame; ?since=head1 returns ONLY the 3rd frame!
                    assertEquals(201, httpPut("$base/m/$mainMailbox", frame(64, fill = 3), "op-c", null).code)
                    val inc = httpGet("$base/m/$mainMailbox?since=$head1")
                    assertEquals(200, inc.code)
                    val incFrames = assertNotNull(MailboxFraming.decode(inc.body))
                    assertEquals(1, incFrames.size)
                    assertTrue(incFrames[0].contentEquals(frame(64, fill = 3)))
                    val head2 = assertNotNull(inc.header("X-Lazi-Log-Head")).toLong()
                    assertTrue(head2 > head1)

                    // Malformed ?since returns 400 (including leading '+').
                    assertEquals(400, httpGet("$base/m/$mainMailbox?since=-5").code)
                    assertEquals(400, httpGet("$base/m/$mainMailbox?since=+5").code)
                    assertEquals(400, httpGet("$base/m/$mainMailbox?since=abc").code)
                    // RFC 9110: ?since= ETag is distinct from full-mailbox ETag.
                    assertNotEquals(full.header("ETag"), inc.header("ETag"))

                    // Advance past retention: GET returns 0 live rows WITHOUT executing a DELETE!
                    clock.addAndGet(120)
                    val afterExpiry = httpGet("$base/m/$mainMailbox")
                    assertEquals(200, afterExpiry.code)
                    assertEquals(0, MailboxFraming.decode(afterExpiry.body)?.size)
                    assertEquals("\"empty\"", afterExpiry.header("ETag"))
                    assertEquals(
                        3,
                        rawRowCount(dbFile, "mailbox_entry"),
                        "GET must be strictly read-only and must not delete expired rows directly",
                    )

                    // Seed a stale admission_spent row and run periodic sweepExpired().
                    val oldEpoch = (clock.get() / 86_400) - 5
                    store.claimAdmission("demo0205", oldEpoch, "d".repeat(64), oldEpoch - 1)
                    assertEquals(1, rawRowCount(dbFile, "admission_spent"))

                    store.sweepExpired()
                    assertEquals(0, rawRowCount(dbFile, "mailbox_entry"))
                    assertEquals(0, rawRowCount(dbFile, "admission_spent"))
                } finally {
                    service.stop()
                }
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `registration-gated mode rejects unregistered PUT, supports pendingMailbox sub-quota, strict admin JSON, and healthz`() {
        val now = 1_700_000_000L
        val issuer = AdmissionIssuer.generate()
        SqliteMailbox.inMemory(
            { now },
            signer,
            maxEntryBytes = 4_096,
            maxEntriesPerPendingMailbox = 2,
            maxBytesPerPendingMailbox = 2_048,
        ).use { store ->
            val registry = CommunityRegistry(store, { now }, maxBytesPerCommunity = 4_096)
            val service = MailboxService(
                store,
                registry = registry,
                operatorToken = operatorToken,
                requireRegistration = true,
            )
            service.start()
            try {
                val base = "http://127.0.0.1:${service.boundPort}"

                // /healthz returns 200 "ok\n" with zero secrets, 405 on POST.
                val health = httpGet("$base/healthz")
                assertEquals(200, health.code)
                assertEquals("ok\n", health.body.decodeToString())
                assertEquals(405, httpPost("$base/healthz", null, "").code)

                // Unregistered mailbox: PUT -> 403, GET -> 200 empty (no enumeration leak).
                assertEquals(403, httpPut("$base/m/$strangerMailbox", frame(), "op-stranger", null).code)
                val strangerGet = httpGet("$base/m/$strangerMailbox")
                assertEquals(200, strangerGet.code)
                assertEquals("\"empty\"", strangerGet.header("ETag"))

                // Strict /admin/communities JSON: reject unknown key with 400.
                val unknownKeyJson = """
                    {
                      "communityId": "demo0205",
                      "issuerDid": "$issuerDid",
                      "mailboxId": "$mainMailbox",
                      "unexpectedKey": "nope"
                    }
                """.trimIndent()
                assertEquals(400, httpPost("$base/admin/communities", operatorToken, unknownKeyJson).code)

                // Pretty-printed JSON with standard whitespace + pendingMailboxId + admission key succeeds (201).
                val validJson = """
                    {
                      "communityId" : "demo0205",
                      "issuerDid"   : "$issuerDid",
                      "mailboxId"   : "$mainMailbox",
                      "pendingMailboxId" : "$pendingMailbox",
                      "admissionModulus" : "${issuer.publicKey.modulusText()}",
                      "admissionExponent" : "${issuer.publicKey.exponentText()}"
                    }
                """.trimIndent()
                assertEquals(201, httpPost("$base/admin/communities", operatorToken, validJson).code)
                assertEquals(pendingMailbox, registry.find("demo0205")?.pendingMailboxId)

                // Main mailbox STILL demands a blind admission permit.
                assertEquals(401, httpPut("$base/m/$mainMailbox", frame(), "op-main-no-permit", null).code)

                // Pending mailbox accepts publishes WITHOUT a blind admission permit, up to its tight sub-quota (2 entries).
                assertEquals(201, httpPut("$base/m/$pendingMailbox", frame(128, fill = 1), "op-p1", null).code)
                assertEquals(201, httpPut("$base/m/$pendingMailbox", frame(128, fill = 2), "op-p2", null).code)
                assertEquals(507, httpPut("$base/m/$pendingMailbox", frame(128, fill = 3), "op-p3", null).code)

                // Non-exact admin sub-path is refused with 404.
                assertEquals(404, httpPost("$base/admin/communities/extra", operatorToken, validJson).code)

                // Cross-column collision: another community trying to claim demo0205's pendingMailbox as its main mailbox
                // MUST be refused with 409 without deleting demo0205 or breaking PUTs!
                val crossCollide = """{"communityId":"stranger-bldg","issuerDid":"$issuerDid","mailboxId":"$pendingMailbox"}"""
                assertEquals(409, httpPost("$base/admin/communities", operatorToken, crossCollide).code)
                assertEquals("demo0205", registry.find("demo0205")?.communityId)
                assertEquals("demo0205", store.communityForMailbox(pendingMailbox)?.communityId)
            } finally {
                service.stop()
            }
        }
    }

    private data class HttpResp(
        val code: Int,
        val body: ByteArray,
        private val rawHeaders: Map<String, String>,
    ) {
        fun header(name: String): String? = rawHeaders[name.lowercase()]
    }

    private fun httpGet(url: String, ifNoneMatch: String? = null): HttpResp {
        val conn = URI.create(url).toURL().openConnection() as HttpURLConnection
        return try {
            conn.requestMethod = "GET"
            conn.instanceFollowRedirects = false
            if (ifNoneMatch != null) conn.setRequestProperty("If-None-Match", ifNoneMatch)
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val body = stream?.use { it.readBytes() } ?: ByteArray(0)
            HttpResp(code, body, singleHeaders(conn))
        } finally {
            conn.disconnect()
        }
    }

    private fun httpPut(url: String, body: ByteArray, opId: String, admission: String?): HttpResp {
        val conn = URI.create(url).toURL().openConnection() as HttpURLConnection
        return try {
            conn.requestMethod = "PUT"
            conn.doOutput = true
            conn.instanceFollowRedirects = false
            conn.setRequestProperty(MailboxProtocol.OPERATION_HEADER, opId)
            if (admission != null) conn.setRequestProperty(MailboxProtocol.ADMISSION_HEADER, admission)
            conn.setFixedLengthStreamingMode(body.size)
            conn.outputStream.use { it.write(body) }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val respBody = stream?.use { it.readBytes() } ?: ByteArray(0)
            HttpResp(code, respBody, singleHeaders(conn))
        } finally {
            conn.disconnect()
        }
    }

    private fun httpPost(url: String, operator: String?, body: String): HttpResp {
        val conn = URI.create(url).toURL().openConnection() as HttpURLConnection
        return try {
            conn.requestMethod = "POST"
            conn.doOutput = true
            conn.instanceFollowRedirects = false
            if (operator != null) conn.setRequestProperty("X-Lazi-Operator", operator)
            conn.outputStream.use { it.write(body.encodeToByteArray()) }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val respBody = stream?.use { it.readBytes() } ?: ByteArray(0)
            HttpResp(code, respBody, singleHeaders(conn))
        } finally {
            conn.disconnect()
        }
    }

    private fun singleHeaders(conn: HttpURLConnection): Map<String, String> =
        conn.headerFields
            .filterKeys { it != null }
            .entries
            .associate { (k, values) -> k.lowercase() to values.firstOrNull().orEmpty() }

    private fun rawRowCount(dbFile: File, table: String): Int =
        DriverManager.getConnection("jdbc:sqlite:${dbFile.absolutePath}").use { c ->
            c.createStatement().use { st ->
                val rs = st.executeQuery("SELECT COUNT(*) FROM $table")
                if (rs.next()) rs.getInt(1) else 0
            }
        }
}
