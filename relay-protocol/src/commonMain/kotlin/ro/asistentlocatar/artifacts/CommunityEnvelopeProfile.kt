package ro.asistentlocatar.artifacts

import ro.asistentlocatar.signing.Jcs
import ro.asistentlocatar.signing.signedObject

/** Parsed framing only. Opening it, and the signature inside it, are separate checks. */
public data class UnverifiedCommunityEnvelope(val encapsulation: ByteArray, val ciphertext: ByteArray) {
    override fun toString(): String = "UnverifiedCommunityEnvelope(redacted)"

    // Generated equality over a `ByteArray` is reference equality, which makes two
    // parses of the same frame unequal. `OutboxEntry` in this repository overrides
    // it for the same reason; the asymmetry was a trap for the next reader.
    override fun equals(other: Any?): Boolean = other is UnverifiedCommunityEnvelope &&
        encapsulation.contentEquals(other.encapsulation) && ciphertext.contentEquals(other.ciphertext)

    override fun hashCode(): Int = encapsulation.contentHashCode() * 31 + ciphertext.contentHashCode()
}

/**
 * The frame every artifact takes on the way to a community mailbox.
 *
 * Deliberately the same suite as [EnrollmentEnvelopeProfile] — RFC 9180 base
 * mode, X25519 / HKDF-SHA256 / AES-128-GCM — because that one is already
 * qualified against two independent providers and a second suite would be a
 * second thing to get right for no gain.
 *
 * What differs is who can open it. An enrollment envelope is sealed to one
 * person's key; this is sealed to **the community's**, which every member holds.
 * That is the whole of the claim, and `community-envelope-v1` states the price:
 * no forward secrecy, and a departing member keeps the key until it is rotated.
 *
 * Base mode authenticates the ciphertext to the recipient and **not the sender**.
 * The community public key travels in an invitation, and an invitation is a thing
 * people forward, so anyone who has seen one can seal a frame. Who wrote a
 * message is settled by the signature inside the plaintext, exactly as it was
 * before any of this was sealed.
 */
public object CommunityEnvelopeProfile {
    public const val MAX_PLAINTEXT_BYTES: Int = 65536
    public const val MAX_FRAME_BYTES: Int = 65596

    /** `LAZC`, version 1, purpose 1, then the RFC 9180 suite ids 0x0020 / 0x0001 / 0x0001. */
    private val header: ByteArray = byteArrayOf(76, 65, 90, 67, 1, 1, 0, 32, 0, 1, 0, 1)
    private val communityIdShape: Regex = Regex("[A-Za-z0-9_-]{1,128}")

    public fun info(): ByteArray = "ro.asistentlocatar.community.hpke.v1".encodeToByteArray()

    /**
     * The community id, and nothing else.
     *
     * A frame lifted into another community's mailbox fails to open rather than
     * opening into the wrong building. The mailbox id is deliberately absent: a
     * community can move relays and rotate its address, and binding the address
     * would make every message already sealed unreadable the moment it changed.
     */
    public fun aad(communityId: String): ByteArray {
        require(communityIdShape.matches(communityId)) { "Invalid community envelope context" }
        return Jcs.canonicalize(signedObject("communityId" to communityId))
    }

    public fun encode(encapsulation: ByteArray, ciphertext: ByteArray): ByteArray {
        require(encapsulation.size == 32 && ciphertext.size in 17..65552) { "Invalid community envelope sizes" }
        return header + encapsulation + ciphertext
    }

    public fun decode(bytes: ByteArray): UnverifiedCommunityEnvelope? {
        if (bytes.size !in 61..MAX_FRAME_BYTES) return null
        // Length first, then every header byte, then the copies. Nothing is
        // allocated from a length this function has not already bounded.
        if (header.indices.any { bytes[it] != header[it] }) return null
        return UnverifiedCommunityEnvelope(bytes.copyOfRange(12, 44), bytes.copyOfRange(44, bytes.size))
    }
}
