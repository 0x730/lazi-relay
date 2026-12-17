package ro.asistentlocatar.signing

/**
 * The sender's name for one artifact in one community — card 0143.
 *
 * The middle identifies a message by this name, so it has to be **stable for the
 * message**: a retry under a fresh name is a second message, stored twice, and
 * the deduplication the outbox depends on stops working.
 *
 * The obvious stable name is the digest of the artifact, and that is what it was
 * while artifacts travelled in the clear. Once they are sealed it stops being
 * acceptable: a notice is short and formulaic, so a published digest of one is a
 * confirmation oracle over exactly the bytes the seal just hid — held in the
 * clear beside them, keyed by mailbox, by the service that must not be able to
 * read them.
 *
 * So the digest goes through the community's own secret. Every member derives the
 * same name for the same message, because every member holds the same key; nobody
 * else can derive it for a message they are guessing, or work backwards from a
 * name they can see.
 */
public object CommunityOperationId {

    /** Separates this use of the community key from sealing, which uses it directly. */
    public const val INFO: String = "lazi-operation-v1"

    /** Sixteen bytes as lowercase hex: long enough not to collide, short enough to be a name. */
    public const val BYTES: Int = 16

    public fun of(communitySecret: ByteArray, communityId: String, artifact: ByteArray): String {
        require(communitySecret.size == 32) { "A community secret is 32 bytes" }
        require(communityId.isNotEmpty()) { "An operation name needs a community" }
        val derived = Hkdf.derive(
            seed = communitySecret,
            salt = communityId.encodeToByteArray(),
            info = "$INFO:${CanonicalDigest.sha256Hex(artifact)}".encodeToByteArray(),
            length = BYTES,
        )
        return derived.joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }
    }
}
