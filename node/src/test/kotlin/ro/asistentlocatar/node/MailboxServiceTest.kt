package ro.asistentlocatar.node

import ro.asistentlocatar.artifacts.CustodyIntake
import ro.asistentlocatar.artifacts.CustodyIntakeResult
import ro.asistentlocatar.signing.HouseholdKey
import kotlin.test.*

/**
 * Two clients that share no state, reaching each other over a real socket.
 *
 * This is the thing that did not exist: no person carries anything, and neither
 * side ever sees the other. They share a mailbox id and nothing else.
 */
class MailboxServiceTest {
    private var clock = 1_000L

    private val signer = CustodySigner(HouseholdKey.fromSeed(ByteArray(32) { 7 }))

    private fun service(block: (MailboxClient, MailboxClient, SqliteMailbox) -> Unit) {
        SqliteMailbox.inMemory({ clock }, signer, retentionSeconds = 60).use { store ->
            val service = MailboxService(store)
            service.start()
            try {
                val base = "http://127.0.0.1:${service.boundPort}"
                block(MailboxClient(base), MailboxClient(base), store)
            } finally {
                service.stop()
            }
        }
    }

    @Test fun `one device publishes and a different device collects, over the wire`() = service { alice, bob, store ->
        val mailbox = "c".repeat(32)
        // It used to say "sealed enrollment response" and be none of those things.
        // The store refuses that now, which is the whole of card 0143.
        val message = frame(128, fill = 7)
        val receipt = assertNotNull(alice.publish(mailbox, "op-1", message))
        // The claim is checked, not trusted: it must name this service, this
        // mailbox, this operation and exactly the bytes that were sent.
        val accepted = assertIs<CustodyIntakeResult.Accepted>(
            CustodyIntake.inspect(receipt.assertion, receipt.detachedJws, store.serviceDid, mailbox, "op-1", message),
        )
        assertEquals(mailbox, accepted.assertion.mailboxId)
        // Bob shares no object, no memory and no state with Alice: only the id.
        val collected = bob.collect(mailbox)
        assertEquals(1, collected.size)
        assertContentEquals(message, collected.single())
    }

    @Test fun `a full-size sealed envelope survives the middle byte for byte`() = service { alice, bob, _ ->
        val mailbox = "d".repeat(32)
        // The largest thing the HPKE profile can produce, so the middle is proven
        // to carry a real response rather than a toy payload.
        val envelope = ro.asistentlocatar.artifacts.CommunityEnvelopeProfile.encode(
            ByteArray(32) { 7 }, ByteArray(65_552) { (it % 251).toByte() },
        )
        assertNotNull(alice.publish(mailbox, "op-1", envelope))
        assertContentEquals(envelope, bob.collect(mailbox).single())
    }

    @Test fun `the middle refuses what the store refuses`() = service { alice, _, _ ->
        assertNull(alice.publish("not-a-mailbox", "op-1", frame()))
        assertNull(alice.publish("e".repeat(32), "op-1", ByteArray(0)))
        assertNull(alice.publish("e".repeat(32), "op-1", ByteArray(65_597)))
        assertNull(alice.publish("e".repeat(32), "not a valid op", frame()))
        // Readable bytes, refused by shape before anything is held.
        assertNull(alice.publish("e".repeat(32), "op-plain", "#ANUNT\nde-la: Casa 7-3\n".encodeToByteArray()))
        // One name, two different messages: refused rather than overwritten.
        assertNotNull(alice.publish("e".repeat(32), "op-2", frame(fill = 1)))
        assertNull(alice.publish("e".repeat(32), "op-2", frame(fill = 2)))
    }

    @Test fun `expiry reaches across the wire without any sweep job`() = service { alice, bob, _ ->
        val mailbox = "f".repeat(32)
        assertNotNull(alice.publish(mailbox, "op-1", frame()))
        assertEquals(1, bob.collect(mailbox).size)
        clock += 60
        assertTrue(bob.collect(mailbox).isEmpty())
    }

    @Test fun `several messages keep their order and separate mailboxes stay separate`() = service { alice, bob, _ ->
        val ours = "1".repeat(32)
        val theirs = "2".repeat(32)
        repeat(3) { assertNotNull(alice.publish(ours, "op-$it", frame(fill = it.toByte()))) }
        assertNotNull(alice.publish(theirs, "op-1", frame(fill = 99)))
        assertEquals(
            listOf(frame(fill = 0), frame(fill = 1), frame(fill = 2)).map { it.toList() },
            bob.collect(ours).map { it.toList() },
        )
        assertEquals(listOf(frame(fill = 99).toList()), bob.collect(theirs).map { it.toList() })
    }
}
