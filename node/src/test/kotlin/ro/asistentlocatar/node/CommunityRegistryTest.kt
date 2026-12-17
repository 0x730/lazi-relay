package ro.asistentlocatar.node

import ro.asistentlocatar.signing.HouseholdKey
import java.net.HttpURLConnection
import java.net.URI
import kotlin.test.*

/**
 * The point where the relay stops being entirely ignorant.
 *
 * Until this table existed it held opaque ids and nothing else. After it, it
 * holds a list of buildings that use the service — which is the price of not
 * leaving a leaked mailbox id as an open door, and is worth bounding tightly.
 * These tests are mostly about what it refuses to learn and who may write to it.
 */
class CommunityRegistryTest {
    private var clock = 1_000L
    private val signer = CustodySigner(HouseholdKey.fromSeed(ByteArray(32) { 7 }))
    private val issuer = "did:key:z6MkkcZGVeYS1idCaC9obR77Mx6nNCxUjckeAowX2wuWFi8T"
    private val mailbox = "1a2b3c4d5e6f708192a3b4c5d6e7f809"
    private val other = "ffffffffffffffffffffffffffffffff"
    private val token = "operator-secret-token"

    private fun store() = SqliteMailbox.inMemory({ clock }, signer, maxEntryBytes = 1_024)

    @Test fun `a registered community is found by id and by its mailbox`() = store().use { s ->
        val registry = CommunityRegistry(s, { clock })
        assertIs<RegistrationResult.Registered>(registry.register("demo7f3a", issuer, mailbox))

        val found = assertNotNull(registry.find("demo7f3a"))
        assertEquals(issuer, found.issuerDid)
        assertEquals(mailbox, found.mailboxId)
        assertEquals(1_000L, found.registeredAtSeconds)
    }

    @Test fun `what the relay stores about a community cannot name a resident`() {
        // The schema is the privacy policy, so this asserts against the table
        // rather than the Kotlin type: a column is what actually gets disclosed,
        // subpoenaed or leaked. Adding one fails here and somebody has to say why
        // — the same guard `mailbox_entry` has had since it was written.
        val driver = app.cash.sqldelight.driver.jdbc.sqlite.JdbcSqliteDriver(
            app.cash.sqldelight.driver.jdbc.sqlite.JdbcSqliteDriver.IN_MEMORY,
        )
        try {
            ro.asistentlocatar.node.db.MailboxDatabase.Schema.create(driver)
            val columns = mutableSetOf<String>()
            driver.executeQuery(
                identifier = null,
                sql = "SELECT name FROM pragma_table_info('community')",
                mapper = { cursor ->
                    app.cash.sqldelight.db.QueryResult.Value(
                        buildList { while (cursor.next().value) add(cursor.getString(0)!!) }
                            .also { columns += it },
                    )
                },
                parameters = 0,
            )
            assertEquals(
                setOf(
                    "community_id", "issuer_did", "mailbox_id", "registered_at",
                    "admission_modulus", "admission_exponent", "pending_mailbox_id",
                ),
                columns,
                "a column was added to what the relay stores about a community",
            )
        } finally {
            driver.close()
        }
    }

    @Test fun `re-registering the same community rotates its issuer key`() = store().use { s ->
        val registry = CommunityRegistry(s, { clock })
        registry.register("demo7f3a", issuer, mailbox)
        val rotated = "did:key:z6MkiumAeSkQLSkZGpmmNK6a8zPtFwWYMgmBciMKffsYcUvw"
        assertIs<RegistrationResult.Registered>(registry.register("demo7f3a", rotated, mailbox))
        assertEquals(rotated, assertNotNull(registry.find("demo7f3a")).issuerDid)
    }

    @Test fun `another community cannot claim a mailbox that is already spoken for`() = store().use { s ->
        val registry = CommunityRegistry(s, { clock })
        registry.register("demo7f3a", issuer, mailbox)
        // Two communities on one mailbox makes "whose quota is this" unanswerable,
        // and would let one building's registration silently redirect another's.
        val refused = assertIs<RegistrationResult.Refused>(registry.register("danube1b", issuer, mailbox))
        assertEquals(RegistrationRejection.MAILBOX_TAKEN, refused.reason)
        assertEquals("demo7f3a", assertNotNull(registry.find("demo7f3a")).communityId)
    }

    @Test fun `malformed values are refused with the reason named`() = store().use { s ->
        val registry = CommunityRegistry(s, { clock })
        assertEquals(
            RegistrationRejection.MALFORMED_COMMUNITY_ID,
            assertIs<RegistrationResult.Refused>(registry.register("", issuer, mailbox)).reason,
        )
        assertEquals(
            RegistrationRejection.MALFORMED_ISSUER,
            assertIs<RegistrationResult.Refused>(registry.register("demo7f3a", "did:web:x", mailbox)).reason,
        )
        assertEquals(
            RegistrationRejection.MALFORMED_MAILBOX,
            assertIs<RegistrationResult.Refused>(registry.register("demo7f3a", issuer, "nothex")).reason,
        )
    }

    @Test fun `a community is bounded across every mailbox it owns`() {
        SqliteMailbox.inMemory(
            { clock }, signer, maxEntryBytes = 1_024, maxBytesPerMailbox = 8_192, maxBytesTotal = 65_536,
        ).use { s ->
            // Budget smaller than the mailbox's own, so the community bound is
            // what bites. Per-mailbox budgets alone would let a community with
            // several mailboxes take the store while each stayed inside its own.
            val registry = CommunityRegistry(s, { clock }, maxBytesPerCommunity = 2_048)
            registry.register("demo7f3a", issuer, mailbox)

            assertTrue(registry.hasRoom(mailbox, 1_024))
            repeat(2) { assertIs<PublishResult.Accepted>(s.publish(mailbox, "op-$it", frame(1_024, fill = 1))) }
            assertFalse(registry.hasRoom(mailbox, 1), "the community budget did not bind")
            // A mailbox belonging to no registered community keeps its old bounds
            // rather than becoming unusable, which is what stops this breaking
            // every mailbox that predates the registry.
            assertTrue(registry.hasRoom(other, 1_024))
        }
    }

    @Test fun `the operator route is absent without a credential, not merely refusing`() = store().use { s ->
        val service = MailboxService(s, registry = CommunityRegistry(s, { clock }), operatorToken = null)
        service.start()
        try {
            // 404 because nothing is mounted. A route that answered 401 would tell
            // an unauthenticated caller that registration exists here.
            assertEquals(404, post("http://127.0.0.1:${service.boundPort}/admin/communities", null, "{}"))
        } finally {
            service.stop()
        }
    }

    @Test fun `registration needs the operator credential, and says nothing without it`() = store().use { s ->
        val registry = CommunityRegistry(s, { clock })
        val service = MailboxService(s, registry = registry, operatorToken = token)
        service.start()
        try {
            val url = "http://127.0.0.1:${service.boundPort}/admin/communities"
            val body = """{"communityId":"demo7f3a","issuerDid":"$issuer","mailboxId":"$mailbox"}"""

            assertEquals(404, post(url, null, body))
            assertEquals(404, post(url, "wrong-token", body))
            assertNull(registry.find("demo7f3a"), "a community was created without the credential")

            assertEquals(201, post(url, token, body))
            assertEquals(issuer, assertNotNull(registry.find("demo7f3a")).issuerDid)
        } finally {
            service.stop()
        }
    }

    @Test fun `a publisher cannot reach registration through the mailbox path`() = store().use { s ->
        val service = MailboxService(s, registry = CommunityRegistry(s, { clock }), operatorToken = token)
        service.start()
        try {
            // The operator surface is a different context entirely; nothing under
            // /m/ leads to it, whatever the path looks like.
            val sneaky = "http://127.0.0.1:${service.boundPort}/m/../admin/communities"
            assertTrue(post(sneaky, token, "{}") in setOf(400, 404))
        } finally {
            service.stop()
        }
    }

    private fun post(url: String, operator: String?, body: String): Int {
        val connection = URI.create(url).toURL().openConnection() as HttpURLConnection
        return try {
            connection.requestMethod = "POST"
            connection.doOutput = true
            connection.connectTimeout = 10_000
            connection.readTimeout = 10_000
            operator?.let { connection.setRequestProperty("X-Lazi-Operator", it) }
            connection.outputStream.use { it.write(body.encodeToByteArray()) }
            connection.responseCode
        } finally {
            connection.disconnect()
        }
    }
}
