package ro.asistentlocatar.node

import ro.asistentlocatar.signing.HouseholdKey
import java.io.File
import kotlin.test.*

/** One store, run in memory here and on disk in the restart tests. */
class MailboxStoreTest {
    private var clock = 1_000L
    private val signer = CustodySigner(HouseholdKey.fromSeed(ByteArray(32) { 7 }))
    private val alice = "a".repeat(32)
    private val bob = "b".repeat(32)

    private fun store(
        retention: Long = 60, perMailbox: Int = 64, total: Int = 4_096, maxEntry: Int = 65_596,
    ) = SqliteMailbox.inMemory({ clock }, signer, retention, maxEntry, perMailbox, total)

    @Test fun `a byte published to one mailbox is collected from it`(): Unit = store().use { s ->
        val accepted = assertIs<PublishResult.Accepted>(s.publish(alice, "op-1", frame(fill = 3)))
        assertEquals(1_060, accepted.expiresAtSeconds)
        assertFalse(accepted.duplicate)
        assertContentEquals(frame(fill = 3), s.collect(alice).single().bytes)
        assertTrue(s.collect(bob).isEmpty())
    }

    @Test fun `the store enforces expiry itself on every read and write`(): Unit = store(retention = 60).use { s ->
        s.publish(alice, "op-1", frame())
        clock = 1_059
        assertEquals(1, s.collect(alice).size)
        clock = 1_060
        assertTrue(s.collect(alice).isEmpty())
        assertEquals(0, s.size())
    }

    @Test fun `a full mailbox refuses rather than evicting a live entry`(): Unit = store(perMailbox = 2).use { s ->
        repeat(2) { assertIs<PublishResult.Accepted>(s.publish(alice, "op-$it", frame(fill = it.toByte()))) }
        val refused = assertIs<PublishResult.Refused>(s.publish(alice, "op-9", frame(fill = 9)))
        assertEquals(MailboxRejection.MAILBOX_FULL, refused.reason)
        assertEquals(
            listOf(frame(fill = 0), frame(fill = 1)).map { it.toList() },
            s.collect(alice).map { it.bytes.toList() },
        )
    }

    @Test fun `the relay that ships holds 256 entries per mailbox, and refuses the 257th as full`() {
        // Raised from 64 (card 0158): at 64, a mailbox on the collector path could
        // fill inside the thirty days. The byte budget is unchanged, and so is the answer when
        // the cap is met: refuse, never evict. Through `open`, because that is the
        // store `Relay` runs; the in-memory one is only what the other tests use.
        val directory = File.createTempFile("lazi-cap-", "").apply { delete(); mkdirs() }
        try {
            SqliteMailbox.open(File(directory, "mailbox.db"), { clock }, signer).use { s ->
                repeat(256) { entry ->
                    assertIs<PublishResult.Accepted>(
                        s.publish(alice, "op-$entry", frame(fill = entry.toByte())),
                        "entry ${entry + 1} was refused",
                    )
                }
                val refused = assertIs<PublishResult.Refused>(s.publish(alice, "op-256", frame(fill = 1)))
                assertEquals(MailboxRejection.MAILBOX_FULL, refused.reason)
                assertEquals(256, s.collect(alice).size)
                // Another mailbox has its own 256.
                assertIs<PublishResult.Accepted>(s.publish(bob, "op-1", frame(fill = 2)))
            }
        } finally {
            check(directory.deleteRecursively())
        }
    }

    @Test fun `malformed ids, operations, empty bodies and oversize entries are refused`(): Unit =
        store(maxEntry = 62).use { s ->
            for (bad in listOf("", "A".repeat(32), "a".repeat(31), "../etc")) {
                assertEquals(
                    MailboxRejection.MALFORMED_ID,
                    assertIs<PublishResult.Refused>(s.publish(bad, "op-1", frame())).reason,
                )
            }
            for (bad in listOf("", "op 1", "a".repeat(129))) {
                assertEquals(
                    MailboxRejection.MALFORMED_OPERATION,
                    assertIs<PublishResult.Refused>(s.publish(alice, bad, frame())).reason,
                )
            }
            assertEquals(
                MailboxRejection.EMPTY,
                assertIs<PublishResult.Refused>(s.publish(alice, "op-1", ByteArray(0))).reason,
            )
            assertEquals(
                MailboxRejection.TOO_LARGE,
                assertIs<PublishResult.Refused>(s.publish(alice, "op-1", frame(63))).reason,
            )
            assertIs<PublishResult.Accepted>(s.publish(alice, "op-1", frame(62)))
        }

    @Test fun `the same operation with the same bytes is one message, and returns the original claim`(): Unit =
        store().use { s ->
            val first = assertIs<PublishResult.Accepted>(s.publish(alice, "op-1", frame(fill = 5)))
            clock += 10
            val again = assertIs<PublishResult.Accepted>(s.publish(alice, "op-1", frame(fill = 5)))
            assertTrue(again.duplicate)
            // Byte-identical, including the acceptance time: it is the same claim,
            // not a new one made about an old message.
            assertContentEquals(first.receipt.assertion, again.receipt.assertion)
            assertEquals(first.receipt.detachedJws, again.receipt.detachedJws)
            assertEquals(1, s.size())
        }

    @Test fun `the same operation naming different bytes is a conflict, never last-write-wins`(): Unit =
        store().use { s ->
            assertIs<PublishResult.Accepted>(s.publish(alice, "op-1", frame(fill = 1)))
            val refused = assertIs<PublishResult.Refused>(s.publish(alice, "op-1", frame(fill = 2)))
            assertEquals(MailboxRejection.DIGEST_CONFLICT, refused.reason)
            // The original survives untouched.
            assertContentEquals(frame(fill = 1), s.collect(alice).single().bytes)
        }

    @Test fun `log positions are strictly increasing, so a rollback would be visible`(): Unit = store().use { s ->
        val positions = (1..3).map {
            val accepted = assertIs<PublishResult.Accepted>(s.publish(alice, "op-$it", frame(fill = it.toByte())))
            accepted.receipt.assertion.decodeToString()
        }
        // Each assertion names a later position than the one before it.
        val seen = positions.map { Regex("\"logPosition\":\"(\\d+)\"").find(it)!!.groupValues[1].toLong() }
        assertEquals(seen.sorted(), seen)
        assertEquals(seen.distinct(), seen)
    }

    @Test fun `a restart takes a new term, so restored positions cannot be reissued silently`() {
        val directory = File.createTempFile("lazi-term-", "").apply { delete(); mkdirs() }
        try {
            val path = File(directory, "mailbox.db")
            val first = SqliteMailbox.open(path, { clock }, signer).use { s ->
                assertIs<PublishResult.Accepted>(s.publish(alice, "op-1", frame(fill = 1))).receipt.assertion.decodeToString()
            }
            val second = SqliteMailbox.open(path, { clock }, signer).use { s ->
                // The message from before the restart is still held.
                assertEquals(1, s.collect(alice).size)
                assertIs<PublishResult.Accepted>(s.publish(alice, "op-2", frame(fill = 2))).receipt.assertion.decodeToString()
            }
            fun term(value: String) = Regex("\"term\":\"(\\d+)\"").find(value)!!.groupValues[1].toLong()
            assertTrue(term(second) > term(first), "a restart must take a later term")
        } finally {
            check(directory.deleteRecursively())
        }
    }
}
