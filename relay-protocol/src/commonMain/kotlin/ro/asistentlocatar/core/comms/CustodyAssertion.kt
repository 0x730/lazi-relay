package ro.asistentlocatar.core.comms

/**
 * What "in service custody" has to mean before anyone relies on it.
 *
 * A digest of the bytes proves nothing: the sender computed those bytes and can
 * compute that digest, so a receipt anyone can produce is not evidence that a
 * service ever held anything. An assertion is the service putting its own name
 * and its own signature to a claim, so a client can hold it, re-check it later,
 * and show it to someone else.
 *
 * [term] and [logPosition] are the part that makes the service auditable rather
 * than merely polite. Together they are strictly increasing for the life of a
 * store, so a client that saw `(5, 100)` and is later shown `(5, 90)` knows the
 * service has been rolled back or forked — which a signature alone would not
 * reveal, because the older assertion is perfectly valid.
 *
 * [retentionExpiresAtSeconds] is a commitment, not a hope: the service says when
 * it will stop holding these bytes, and the store enforces it on every access.
 */
public data class CustodyAssertion(
    val serviceDid: String,
    val term: Long,
    val logPosition: Long,
    val mailboxId: String,
    val operationId: String,
    val ciphertextDigest: String,
    val acceptedAtSeconds: Long,
    val retentionExpiresAtSeconds: Long,
) {
    override fun toString(): String = "CustodyAssertion(redacted)"
}

/**
 * The assertion as it travels: canonical bytes plus the detached signature over
 * them, the same shape every other signed record in this repository takes.
 */
public data class CustodyReceipt(
    val assertion: ByteArray,
    val detachedJws: String,
) {
    override fun toString(): String = "CustodyReceipt(redacted)"

    override fun equals(other: Any?): Boolean = other is CustodyReceipt &&
        assertion.contentEquals(other.assertion) && detachedJws == other.detachedJws

    override fun hashCode(): Int = assertion.contentHashCode() * 31 + detachedJws.hashCode()
}
