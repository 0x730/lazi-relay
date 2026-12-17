package ro.asistentlocatar.node

import ro.asistentlocatar.signing.HouseholdKey
import java.io.File
import java.sql.DriverManager
import java.sql.Statement
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * A relay that has been running must survive the next deploy.
 *
 * This was found the only way it could be: by deploying. The store is created
 * once, when the file does not exist, and was then opened untouched forever
 * after — so the `community` table that arrived with 0139 was never created on
 * the relay that had been running since 2026-09-13. Every publish answered 500
 * while `GET` kept working, because only the write path reaches the new table.
 *
 * No test could see it, and that is the point of this one: every other test
 * starts from an empty database, where `Schema.create` has just run and the
 * schema is current by construction.
 */
class StoreMigrationTest {
    private val signer = CustodySigner(HouseholdKey.fromSeed(ByteArray(32) { 7 }))
    private val alice = "a".repeat(32)

    /** The store exactly as the deployed relay has it: no `community`, no recorded version. */
    private fun storeAsDeployedBefore0139(path: File) {
        SqliteMailbox.open(path, { 1_000L }, signer).use { it.publish(alice, "op-old", frame(fill = 1)) }
        DriverManager.getConnection("jdbc:sqlite:${path.absolutePath}").use { connection ->
            connection.createStatement().use { statement ->
                statement.executeUpdate("DROP INDEX IF EXISTS community_mailbox")
                statement.executeUpdate("DROP TABLE IF EXISTS community")
                statement.executeUpdate("DROP TABLE IF EXISTS admission_spent")
                dropDeviceProfileTables(statement)
                statement.executeUpdate("PRAGMA user_version = 0")
            }
        }
    }

    private fun dropDeviceProfileTables(statement: Statement) {
        statement.executeUpdate("DROP INDEX mailbox_entry_feed_position")
        statement.executeUpdate("DROP INDEX mailbox_entry_feed_expiry")
        statement.executeUpdate("ALTER TABLE mailbox_entry DROP COLUMN feed_position")
        statement.executeUpdate("DROP TABLE IF EXISTS community_module_mailbox")
        statement.executeUpdate("DROP TABLE IF EXISTS device_module_route")
        statement.executeUpdate("DROP TABLE device_writer")
        statement.executeUpdate("DROP TABLE device_route")
        statement.executeUpdate("DROP TABLE device_clock")
    }

    private fun tables(path: File): Set<String> =
        DriverManager.getConnection("jdbc:sqlite:${path.absolutePath}").use { connection ->
            connection.createStatement().use { statement ->
                val rows = statement.executeQuery("SELECT name FROM sqlite_master WHERE type='table'")
                buildSet { while (rows.next()) add(rows.getString(1)) }
            }
        }

    @Test fun `a store from before the community table still accepts a publish`() {
        val directory = File.createTempFile("lazi-migrate-", "").apply { delete(); mkdirs() }
        try {
            val path = File(directory, "mailbox.db")
            storeAsDeployedBefore0139(path)
            assertTrue("community" !in tables(path), "the fixture must start without the table")

            // Opening is what has to repair it. This is the line the deploy needed.
            SqliteMailbox.open(path, { 2_000L }, signer).use { store ->
                assertIs<PublishResult.Accepted>(
                    store.publish(alice, "op-new", frame(fill = 2)),
                    "a publish after the upgrade returned 500 in production",
                )
                // The message from before the upgrade is still there.
                assertEquals(2, store.collect(alice).size)
            }
            assertTrue("community" in tables(path), "the migration must create what the new code queries")
        } finally {
            check(directory.deleteRecursively())
        }
    }

    private fun userVersion(path: File): Long =
        DriverManager.getConnection("jdbc:sqlite:${path.absolutePath}").use { connection ->
            connection.createStatement().use { statement ->
                val rows = statement.executeQuery("PRAGMA user_version")
                if (rows.next()) rows.getLong(1) else 0L
            }
        }

    @Test fun `an empty store file is a store with no schema, not a store to migrate`() {
        // A zero-length `mailbox.db` is a file, so "does the file exist" sent it
        // down the migration path — which creates only what migrations *add* and
        // never the tables they assume. The relay then failed to start at all,
        // rather than failing one request. Reachable by `touch`, an interrupted
        // copy, or a restore from a partial backup.
        val directory = File.createTempFile("lazi-empty-", "").apply { delete(); mkdirs() }
        try {
            val path = File(directory, "mailbox.db")
            check(path.createNewFile() && path.length() == 0L)

            SqliteMailbox.open(path, { 1_000L }, signer).use { store ->
                assertIs<PublishResult.Accepted>(store.publish(alice, "op-1", frame()))
                assertEquals(1, store.collect(alice).size)
            }
            assertTrue(tables(path).containsAll(setOf("mailbox_entry", "service_state", "community")))
        } finally {
            check(directory.deleteRecursively())
        }
    }

    @Test fun `a store from a later build is refused, and never stamped backwards`() {
        // Rolling the binary back is a supported move — the deploy script does it
        // on a failed verification. An older build must not write into a schema it
        // does not understand, and must not stamp the version down: the next
        // upgrade would then re-run migrations over a schema that already has
        // them, and a normally-written migration would fail on every start after.
        val directory = File.createTempFile("lazi-future-", "").apply { delete(); mkdirs() }
        try {
            val path = File(directory, "mailbox.db")
            SqliteMailbox.open(path, { 1_000L }, signer).use { it.publish(alice, "op-1", frame()) }
            DriverManager.getConnection("jdbc:sqlite:${path.absolutePath}").use { connection ->
                connection.createStatement().use { it.executeUpdate("PRAGMA user_version = 99") }
            }

            assertFailsWith<IllegalStateException> { SqliteMailbox.open(path, { 2_000L }, signer) }
            assertEquals(99L, userVersion(path), "the store was stamped backwards by a build that refused it")
        } finally {
            check(directory.deleteRecursively())
        }
    }

    @Test fun `opening twice is not an error, and a fresh store needs no migration`() {
        val directory = File.createTempFile("lazi-migrate2-", "").apply { delete(); mkdirs() }
        try {
            val path = File(directory, "mailbox.db")
            SqliteMailbox.open(path, { 1_000L }, signer).use {
                assertIs<PublishResult.Accepted>(it.publish(alice, "op-1", frame()))
            }
            // The create path must record the version. Without this the test
            // passed either way: a store left at 0 simply gets migrated on the
            // next open, `CREATE TABLE IF NOT EXISTS` no-ops, and everything
            // below still holds — so "needed no migration" was indistinguishable
            // from "silently migrated again", and `1.sqm`'s promise that later
            // migrations may be written normally rests on exactly this.
            assertEquals(7L, userVersion(path), "a freshly created store must record its version")

            // A second open of an already-current store must be a no-op, not a
            // second attempt to create tables that exist.
            SqliteMailbox.open(path, { 1_000L }, signer).use {
                assertIs<PublishResult.Accepted>(it.publish(alice, "op-2", frame(fill = 9)))
                assertEquals(2, it.collect(alice).size)
            }
            assertTrue("community" in tables(path))
            assertEquals(7L, userVersion(path))
        } finally {
            check(directory.deleteRecursively())
        }
    }

    @Test fun `v3 store gains pending routes and device tables without losing retained bytes`() {
        val directory = File.createTempFile("lazi-migrate-v3-v4-", "").apply { delete(); mkdirs() }
        try {
            val path = File(directory, "mailbox.db")
            SqliteMailbox.open(path, { 1_000L }, signer).use { it.publish(alice, "op-1", frame()) }
            // Simulate a v3 store before pending_mailbox_id existed.
            DriverManager.getConnection("jdbc:sqlite:${path.absolutePath}").use { c ->
                c.createStatement().use { st ->
                    st.executeUpdate("DROP INDEX IF EXISTS community_pending_mailbox")
                    st.executeUpdate("DROP INDEX IF EXISTS community_mailbox")
                    st.executeUpdate("DROP TABLE IF EXISTS community")
                    st.executeUpdate(
                        """
                        CREATE TABLE community (
                            community_id TEXT NOT NULL PRIMARY KEY,
                            issuer_did TEXT NOT NULL,
                            mailbox_id TEXT NOT NULL,
                            registered_at INTEGER NOT NULL,
                            admission_modulus TEXT,
                            admission_exponent TEXT
                        )
                        """.trimIndent(),
                    )
                    st.executeUpdate("CREATE UNIQUE INDEX community_mailbox ON community(mailbox_id)")
                    dropDeviceProfileTables(st)
                    st.executeUpdate("PRAGMA user_version = 3")
                }
            }

            SqliteMailbox.open(path, { 2_000L }, signer).use { store ->
                assertEquals(1, store.collect(alice).size)
                val registry = CommunityRegistry(store, { 2_000L })
                val res = registry.register(
                    communityId = "demo-v4",
                    issuerDid = "did:key:z6MkkcZGVeYS1idCaC9obR77Mx6nNCxUjckeAowX2wuWFi8T",
                    mailboxId = "11111111111111111111111111111111",
                    pendingMailboxId = "22222222222222222222222222222222",
                )
                assertIs<RegistrationResult.Registered>(res)
                assertEquals("22222222222222222222222222222222", registry.find("demo-v4")?.pendingMailboxId)
            }
            assertEquals(7L, userVersion(path))
        } finally {
            check(directory.deleteRecursively())
        }
    }
}
