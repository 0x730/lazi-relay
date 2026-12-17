package ro.asistentlocatar.node

import ro.asistentlocatar.signing.HouseholdKey
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.*

/**
 * The two things independent review found in the relay's own start-up path.
 *
 * Both were invisible from the tests that existed, because until `Relay.kt` there
 * was no start-up path: the service was a class tests constructed, and nothing
 * ever created a key file or left a process running for someone to hold open.
 */
class RelayHardeningTest {
    private val signer = CustodySigner(HouseholdKey.fromSeed(ByteArray(32) { 7 }))
    private val alice = "a".repeat(32)

    private fun scratch(name: String): File = Files.createTempDirectory(name).toFile()

    /**
     * What this catches, and what it does not.
     *
     * It fails if the seed is created without an owner-only mode at all. It does
     * **not** distinguish creating it owner-only from creating it wide and
     * chmod-ing afterwards, because the resting mode is identical either way —
     * verified by mutation, not assumed: reinstating write-then-chmod leaves this
     * test green.
     *
     * The window itself is closed by construction rather than by this assertion.
     * The mode is a creation attribute passed to `open(2)`, so there is no instant
     * at which the file exists under a wider one. That matters because independent
     * review demonstrated the window open under the previous write-then-chmod
     * code — five runs out of five observed `0644` before `0600`, and a reader
     * that opened in the gap kept its descriptor across the change and read the
     * whole seed. No non-racy test can assert an absence of instants; the
     * assertion below is the part a test can hold.
     */
    @Test fun `a service seed is created owner-only`() {
        val directory = scratch("relay-identity")
        val seed = File(directory, "keys/service.seed").toPath()
        val key = createServiceIdentity(seed)

        assertEquals(
            PosixFilePermissions.fromString("rw-------"),
            Files.getPosixFilePermissions(seed),
            "the seed is readable beyond its owner",
        )
        assertTrue(
            Files.getPosixFilePermissions(seed.parent).none { it in SHARED },
            "the directory holding the seed is reachable beyond its owner",
        )
        // It really is the identity, not an empty file with the right mode.
        assertEquals(key.did, HouseholdKey.fromEncryptedBackupSeedOrNull(seed.toFile().readText())?.did)
    }

    @Test fun `an existing identity is never overwritten, and the check is the creation`() {
        val directory = scratch("relay-identity-twice")
        val seed = File(directory, "service.seed").toPath()
        val first = createServiceIdentity(seed)
        val before = seed.toFile().readText()

        assertFailsWith<FileAlreadyExistsException> { createServiceIdentity(seed) }
        // Not merely refused: untouched. A relay that quietly re-minted here would
        // read to every client that pinned `first` as a key change.
        assertEquals(before, seed.toFile().readText())
        assertEquals(first.did, HouseholdKey.fromEncryptedBackupSeedOrNull(before)?.did)
    }

    @Test fun `a directory reachable beyond its owner is reported, and never silently changed`() {
        val directory = scratch("relay-store-dir")
        val data = File(directory, "data").toPath()
        // Absent: created owner-only, nothing to report.
        assertEquals(emptyList(), sharedPermissionsOf(data))

        Files.setPosixFilePermissions(data, PosixFilePermissions.fromString("rwxr-x---"))
        val shared = sharedPermissionsOf(data)
        assertTrue(PosixFilePermission.GROUP_READ in shared, "a group-readable data directory is not a boundary")
        // Reported, not repaired: pointing the store at a shared path and having the
        // relay quietly chmod it would be a worse failure than the one it prevents.
        assertEquals(
            PosixFilePermissions.fromString("rwxr-x---"),
            Files.getPosixFilePermissions(data),
        )
    }

    @Test fun `one connection that never sends its body does not stop the relay`() {
        SqliteMailbox.inMemory({ 1_000L }, signer).use { store ->
            val service = MailboxService(store, limiter = RateLimiter({ 1_000L }), workers = 4)
            service.start()
            try {
                // Announce a body and send none. Given no executor the JDK's server
                // runs handlers on its accept thread, so this one socket — needing no
                // mailbox that exists, and refused by nothing that runs before the
                // body is read — was a total outage.
                Socket().use { staller ->
                    staller.connect(InetSocketAddress("127.0.0.1", service.boundPort), 5_000)
                    staller.getOutputStream().write(
                        (
                            "PUT /m/${"b".repeat(32)} HTTP/1.1\r\nHost: localhost\r\n" +
                                "X-Lazi-Operation: op-1\r\nContent-Length: 5000\r\n\r\n"
                            ).encodeToByteArray(),
                    )
                    staller.getOutputStream().flush()

                    val client = MailboxClient("http://127.0.0.1:${service.boundPort}")
                    assertNotNull(
                        client.publish(alice, "op-1", frameOf("sealed".encodeToByteArray())),
                        "a stalled connection took the relay offline",
                    )
                    assertEquals(1, store.collect(alice).size)
                }
            } finally {
                service.stop()
            }
        }
    }

    private companion object {
        val SHARED = setOf(
            PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE,
            PosixFilePermission.GROUP_EXECUTE, PosixFilePermission.OTHERS_READ,
            PosixFilePermission.OTHERS_WRITE, PosixFilePermission.OTHERS_EXECUTE,
        )
    }
}
