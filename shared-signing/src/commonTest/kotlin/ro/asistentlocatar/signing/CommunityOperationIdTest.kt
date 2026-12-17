package ro.asistentlocatar.signing

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * Stable for the message, and opaque to whoever carries it.
 *
 * Those two are in tension, which is why this exists at all: the stable name the
 * outbox needs used to be a public digest of the plaintext, and that is a
 * confirmation oracle over a notice anybody could guess.
 */
class CommunityOperationIdTest {

    private val secret = ByteArray(32) { (it + 1).toByte() }
    private val other = ByteArray(32) { (it + 2).toByte() }
    private val notice = "#ANUNT\nde-la: Casa 7-3\ntitlu: test\ntext: test\n".encodeToByteArray()

    @Test fun `the same message in the same community always has the same name`() {
        assertEquals(
            CommunityOperationId.of(secret, "community-1", notice),
            CommunityOperationId.of(secret.copyOf(), "community-1", notice.copyOf()),
        )
    }

    @Test fun `it is a mailbox-shaped name`() {
        val name = CommunityOperationId.of(secret, "community-1", notice)
        assertEquals(32, name.length)
        assertTrue(Regex("[0-9a-f]{32}").matches(name))
        assertTrue(MailboxProtocolShape.OPERATION_ID.matches(name))
    }

    @Test fun `a different message, community or key is a different name`() {
        val name = CommunityOperationId.of(secret, "community-1", notice)
        assertNotEquals(name, CommunityOperationId.of(secret, "community-1", "other".encodeToByteArray()))
        assertNotEquals(name, CommunityOperationId.of(secret, "community-2", notice))
        assertNotEquals(name, CommunityOperationId.of(other, "community-1", notice))
    }

    @Test fun `it is not the digest anybody could have computed`() {
        // The whole point: someone who guesses the notice must not be able to
        // confirm the guess against what the relay is holding.
        assertNotEquals(CanonicalDigest.sha256Hex(notice).take(32), CommunityOperationId.of(secret, "community-1", notice))
    }

    @Test fun `missing context is refused rather than folded into a default`() {
        assertFailsWith<IllegalArgumentException> { CommunityOperationId.of(ByteArray(31), "community-1", notice) }
        assertFailsWith<IllegalArgumentException> { CommunityOperationId.of(secret, "", notice) }
    }
}

/** The shape the relay's protocol pins, restated here because shared-signing does not depend on core. */
private object MailboxProtocolShape {
    val OPERATION_ID: Regex = Regex("[A-Za-z0-9_-]{1,128}")
}
