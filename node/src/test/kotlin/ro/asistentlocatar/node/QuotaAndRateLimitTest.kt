package ro.asistentlocatar.node

import ro.asistentlocatar.signing.HouseholdKey
import java.io.File
import java.nio.file.Files
import kotlin.test.*

class QuotaAndRateLimitTest {
    private var clock = 1_000L
    private val signer = CustodySigner(HouseholdKey.fromSeed(ByteArray(32) { 7 }))
    private val alice = "a".repeat(32)
    private val bob = "b".repeat(32)

    private fun store(perMailboxBytes: Long = 4L * 1024 * 1024, totalBytes: Long = 256L * 1024 * 1024) =
        SqliteMailbox.inMemory(
            { clock }, signer, maxEntryBytes = 1_024, maxBytesPerMailbox = perMailboxBytes,
            maxBytesTotal = totalBytes,
        )

    @Test fun `a mailbox at its byte budget refuses, and never evicts to make room`(): Unit =
        store(perMailboxBytes = 2_048).use { s ->
            repeat(2) { assertIs<PublishResult.Accepted>(s.publish(alice, "op-$it", frame(1_024, fill = 1))) }
            val refused = assertIs<PublishResult.Refused>(s.publish(alice, "op-3", frame()))
            assertEquals(MailboxRejection.MAILBOX_BYTES_FULL, refused.reason)
            // Both originals survive *as their own bytes*: a quota is not satisfied by
            // deleting what the service already promised under an unexpired assertion.
            // A count would not say this — evicting one entry and inserting the new one
            // also leaves two — so the surviving content is what the assertion checks.
            val survivors = s.collect(alice)
            assertEquals(2, survivors.size)
            for (entry in survivors) assertContentEquals(frame(1_024, fill = 1), entry.bytes)
            // A different mailbox has its own budget and is unaffected.
            assertIs<PublishResult.Accepted>(s.publish(bob, "op-1", frame(1_024, fill = 2)))
        }

    @Test fun `the store's own byte budget is checked before custody is granted`(): Unit =
        // Total equals one mailbox's allowance, so two mailboxes together reach it.
        store(perMailboxBytes = 2_048, totalBytes = 2_048).use { s ->
            assertIs<PublishResult.Accepted>(s.publish(alice, "op-1", frame(1_024, fill = 1)))
            assertIs<PublishResult.Accepted>(s.publish(bob, "op-1", frame(1_024, fill = 2)))
            val refused = assertIs<PublishResult.Refused>(s.publish(bob, "op-2", frame(fill = 3)))
            assertEquals(MailboxRejection.STORE_BYTES_FULL, refused.reason)
        }

    @Test fun `expiry frees budget, because the promise has ended rather than been broken`(): Unit =
        SqliteMailbox.inMemory(
            { clock }, signer, retentionSeconds = 60, maxEntryBytes = 1_024, maxBytesPerMailbox = 1_024,
        ).use { s ->
            assertIs<PublishResult.Accepted>(s.publish(alice, "op-1", frame(1_024, fill = 1)))
            assertEquals(
                MailboxRejection.MAILBOX_BYTES_FULL,
                assertIs<PublishResult.Refused>(s.publish(alice, "op-2", frame())).reason,
            )
            clock += 60
            assertIs<PublishResult.Accepted>(s.publish(alice, "op-2", frame()))
        }

    @Test fun `a burst against one mailbox is bounded and refills over time`() {
        val limiter = RateLimiter({ clock }, burst = 3, refillPerSecond = 1.0)
        repeat(3) { assertTrue(limiter.allow(alice), "the burst itself is allowed") }
        assertFalse(limiter.allow(alice))
        // A second passes: one token back, one request through.
        clock += 1
        assertTrue(limiter.allow(alice))
        assertFalse(limiter.allow(alice))
    }

    @Test fun `one mailbox being hammered does not starve another`() {
        val limiter = RateLimiter({ clock }, burst = 2, refillPerSecond = 1.0)
        repeat(2) { assertTrue(limiter.allow(alice)) }
        assertFalse(limiter.allow(alice))
        // Buckets are per mailbox, so a flood against one is contained to it.
        repeat(2) { assertTrue(limiter.allow(bob)) }
    }

    @Test fun `the tracked table is bounded, so invented mailbox ids cannot grow it`() {
        val limiter = RateLimiter({ clock }, burst = 1, maxTrackedMailboxes = 8)
        repeat(50) { limiter.allow("%032x".format(it)) }
        assertTrue(limiter.tracked() <= 8, "an attacker inventing ids must not grow this without limit")
    }

    @Test fun `a real request over a real socket leaves no address in anything the relay wrote`() {
        val directory = Files.createTempDirectory("relay-blind").toFile()
        SqliteMailbox.open(File(directory, "mailbox.db"), { clock }, signer).use { s ->
            val service = MailboxService(s, limiter = RateLimiter({ clock }))
            service.start()
            try {
                // A real socket, so the service genuinely has an address it could keep.
                val client = MailboxClient("http://127.0.0.1:${service.boundPort}")
                assertNotNull(client.publish(alice, "op-1", frameOf("sealed".encodeToByteArray())))
            } finally {
                service.stop()
            }
        }
        // Everything the relay committed to disk, write-ahead log included.
        val written = directory.listFiles().orEmpty().map { it.readBytes() }
        // The positive control, and the reason this test can fail: the ciphertext is
        // findable by exactly the search that looks for the address, so an address
        // written anywhere alongside it would be found too.
        assertTrue(written.any { it.holds("sealed") }, "the ciphertext reached the store")
        assertFalse(written.any { it.holds("127.0.0.1") }, "the relay wrote down the address it was handed")
    }

    /** Does this file contain [text] anywhere in it, byte for byte? */
    private fun ByteArray.holds(text: String): Boolean {
        val needle = text.encodeToByteArray()
        return (0..size - needle.size).any { start ->
            needle.indices.all { this[start + it] == needle[it] }
        }
    }

    @Test fun `a mailbox filled to its byte budget is still readable over the wire`() {
        // The defect this guards: the per-mailbox budget was set to exactly the
        // clients' response cap, with nothing allowed for the framing header. A
        // mailbox filled to the budget then framed larger than the cap, and the
        // client reported it as *empty* rather than as a failure — so anyone
        // holding a mailbox id could make it unreadable until retention expired,
        // and the reader would be told there was simply nothing there.
        val entry = 1_024
        val budget = 8L * entry
        SqliteMailbox.inMemory(
            { clock }, signer, maxEntryBytes = entry, maxEntriesPerMailbox = 8,
            maxBytesPerMailbox = budget, maxBytesTotal = budget,
        ).use { s ->
            val service = MailboxService(s)
            service.start()
            try {
                val client = MailboxClient(
                    "http://127.0.0.1:${service.boundPort}",
                    // Exactly the failing configuration: the cap equals the budget,
                    // so the framing is what tips it over.
                    maxResponseBytes = budget.toInt() + MailboxClient.framingOverhead(8),
                )
                repeat(8) { assertNotNull(client.publish(alice, "op-$it", frame(entry, fill = 3))) }
                assertEquals(8, s.collect(alice).size, "the store really is full")
                val collected = client.collect(alice)
                assertEquals(8, collected.size, "a full mailbox came back short or empty")
                for (bytes in collected) assertEquals(entry, bytes.size)
            } finally {
                service.stop()
            }
        }
    }

    @Test fun `an invalid mailbox id is refused before anything is keyed on it`() {
        store().use { s ->
            val limiter = RateLimiter({ clock })
            val service = MailboxService(s, limiter = limiter)
            service.start()
            try {
                // The defect this guards. The limiter used to key a bucket on the raw
                // request path, so a caller holding no mailbox id at all chose both how
                // many entries the table held and how many bytes each key was — the
                // table was bounded in rows and unbounded in memory.
                val client = MailboxClient("http://127.0.0.1:${service.boundPort}")
                assertNull(client.publish("z".repeat(100_000), "op-1", frame()))
                assertNull(client.publish("not-hex-and-too-short", "op-1", frame()))
                assertEquals(0, limiter.tracked(), "nothing is keyed on an id the service refused")
                // A valid id still gets its bucket, so the guard refuses the right things.
                assertNotNull(client.publish(alice, "op-1", frame(fill = 1)))
                assertEquals(1, limiter.tracked())
            } finally {
                service.stop()
            }
        }
    }

    @Test fun `the least recently used bucket is the one dropped, not the longest established`() {
        val limiter = RateLimiter({ clock }, burst = 1, maxTrackedMailboxes = 2)
        limiter.allow(alice)
        limiter.allow(bob)
        // Alice publishes again, so bob is now the least recently used of the two.
        clock += 1
        limiter.allow(alice)
        // A third mailbox arrives and one bucket must go. Insertion order would drop
        // alice — the established publisher — and keep bob. Access order drops bob.
        val carol = "c".repeat(32)
        limiter.allow(carol)
        assertEquals(2, limiter.tracked())
        // Alice's bucket survived, so her spent token is still spent.
        assertFalse(limiter.allow(alice), "the established publisher kept its bucket")
    }

    @Test fun `a rate-limited request is refused over the wire without reaching the store`() {
        store().use { s ->
            val service = MailboxService(s, limiter = RateLimiter({ clock }, burst = 2))
            service.start()
            try {
                val client = MailboxClient("http://127.0.0.1:${service.boundPort}")
                assertNotNull(client.publish(alice, "op-1", frame(fill = 1)))
                assertNotNull(client.publish(alice, "op-2", frame(fill = 2)))
                // Third request in the burst window: refused at the edge.
                assertNull(client.publish(alice, "op-3", frame(fill = 3)))
                assertEquals(2, s.collect(alice).size, "a refused request never reached the store")
            } finally {
                service.stop()
            }
        }
    }
}
