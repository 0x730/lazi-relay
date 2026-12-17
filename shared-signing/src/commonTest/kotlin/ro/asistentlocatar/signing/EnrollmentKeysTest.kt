package ro.asistentlocatar.signing

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

/**
 * Separation, and repeatability. Those are the only two things here.
 *
 * Repeatable, or a restored phone cannot open a grant it is waiting for.
 * Separate, or one leaked key opens more than the one exchange it belongs to —
 * and the worst case, an administrator's request key that equals a resident's
 * reply key, would let a resident read every other resident's request.
 */
class EnrollmentKeysTest {

    private val seed = ByteArray(HouseholdKey.SEED_BYTES) { (it + 5).toByte() }
    private val community = "9BYzAer6QtbStWaJLKusZT"

    @Test fun `the same inputs derive the same material`() {
        assertContentEquals(
            EnrollmentKeys.requestIkm(seed, community),
            EnrollmentKeys.requestIkm(seed.copyOf(), community),
        )
        assertContentEquals(
            EnrollmentKeys.replyIkm(seed, community, "request-1"),
            EnrollmentKeys.replyIkm(seed.copyOf(), community, "request-1"),
        )
    }

    @Test fun `a request key and a reply key are never the same`() {
        assertFalse(
            EnrollmentKeys.requestIkm(seed, community)
                .contentEquals(EnrollmentKeys.replyIkm(seed, community, "request-1")),
        )
    }

    @Test fun `two requests do not share a reply key`() {
        assertFalse(
            EnrollmentKeys.replyIkm(seed, community, "request-1")
                .contentEquals(EnrollmentKeys.replyIkm(seed, community, "request-2")),
        )
    }

    @Test fun `a community key is separate from both, and from another community's`() {
        val community1 = EnrollmentKeys.communityIkm(seed, community)
        assertFalse(community1.contentEquals(EnrollmentKeys.requestIkm(seed, community)))
        assertFalse(community1.contentEquals(EnrollmentKeys.replyIkm(seed, community, "request-1")))
        assertFalse(community1.contentEquals(EnrollmentKeys.communityIkm(seed, "other-community")))
        // Repeatable, because an administrator who reinstalls must still be able
        // to read their own building's messages.
        assertContentEquals(community1, EnrollmentKeys.communityIkm(seed.copyOf(), community))
        assertEquals(32, community1.size)
        assertFailsWith<IllegalArgumentException> { EnrollmentKeys.communityIkm(seed, "") }
        assertFailsWith<IllegalArgumentException> { EnrollmentKeys.communityIkm(ByteArray(31), community) }
    }

    @Test fun `an inbox key opens neither the building nor a join`() {
        val inbox = EnrollmentKeys.inboxIkm(seed, community)
        assertFalse(inbox.contentEquals(EnrollmentKeys.communityIkm(seed, community)))
        assertFalse(inbox.contentEquals(EnrollmentKeys.requestIkm(seed, community)))
        assertFalse(inbox.contentEquals(EnrollmentKeys.replyIkm(seed, community, "request-1")))
        assertFalse(inbox.contentEquals(EnrollmentKeys.inboxIkm(seed, "other-community")))
        assertContentEquals(inbox, EnrollmentKeys.inboxIkm(seed.copyOf(), community))
        assertFailsWith<IllegalArgumentException> { EnrollmentKeys.inboxIkm(seed, "") }
    }

    @Test fun `two communities do not share a request key`() {
        assertFalse(
            EnrollmentKeys.requestIkm(seed, community)
                .contentEquals(EnrollmentKeys.requestIkm(seed, "other-community")),
        )
    }

    @Test fun `neither is the household seed, nor its signing key, nor its MLS key`() {
        val request = EnrollmentKeys.requestIkm(seed, community)
        val reply = EnrollmentKeys.replyIkm(seed, community, "request-1")
        val shared = EnrollmentKeys.communityIkm(seed, community)
        val inbox = EnrollmentKeys.inboxIkm(seed, community)

        for (derived in listOf(request, reply, shared, inbox)) {
            assertFalse(derived.contentEquals(seed))
            assertFalse(derived.contentEquals(ComplexIdentity.derive(seed, community).key.publicKey))
            assertFalse(
                derived.contentEquals(MlsSignatureIdentity.derive(seed, community).exportSeedForEngine()),
            )
        }
    }

    @Test fun `everything is the length RFC 9180 asks for`() {
        assertEquals(32, EnrollmentKeys.IKM_BYTES)
        assertEquals(32, EnrollmentKeys.requestIkm(seed, community).size)
        assertEquals(32, EnrollmentKeys.replyIkm(seed, community, "r").size)
    }

    @Test fun `missing context is refused rather than folded into a default`() {
        assertFailsWith<IllegalArgumentException> { EnrollmentKeys.requestIkm(seed, "") }
        assertFailsWith<IllegalArgumentException> { EnrollmentKeys.replyIkm(seed, community, "") }
        assertFailsWith<IllegalArgumentException> { EnrollmentKeys.replyIkm(seed, "", "r") }
        assertFailsWith<IllegalArgumentException> { EnrollmentKeys.requestIkm(ByteArray(31), community) }
    }
}
