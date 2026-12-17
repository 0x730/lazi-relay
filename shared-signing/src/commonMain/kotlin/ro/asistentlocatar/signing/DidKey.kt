package ro.asistentlocatar.signing

/**
 * `did:key` for Ed25519, per §4 of the contract:
 *
 *     did:key:z<base58btc( 0xed 0x01 || <32 raw public key bytes> )>
 *
 * `0xed01` is the multicodec for an Ed25519 public key and the leading `z` is
 * the multibase tag for base58btc. Every Ed25519 `did:key` therefore begins
 * `did:key:z6Mk`, which is a cheap sanity check and is asserted in the tests.
 */
public object DidKey {

    private const val PREFIX = "did:key:z"
    private val MULTICODEC_ED25519 = byteArrayOf(0xED.toByte(), 0x01)
    public const val PUBLIC_KEY_BYTES: Int = 32

    public fun encode(publicKey: ByteArray): String {
        require(publicKey.size == PUBLIC_KEY_BYTES) {
            "An Ed25519 public key is $PUBLIC_KEY_BYTES bytes, got ${publicKey.size}"
        }
        return PREFIX + Base58.encode(MULTICODEC_ED25519 + publicKey)
    }

    /** Returns null when [did] is not a well-formed Ed25519 `did:key`. */
    public fun decodeOrNull(did: String): ByteArray? {
        if (!did.startsWith(PREFIX)) return null
        val decoded = Base58.decodeOrNull(did.removePrefix(PREFIX)) ?: return null
        if (decoded.size != MULTICODEC_ED25519.size + PUBLIC_KEY_BYTES) return null
        if (decoded[0] != MULTICODEC_ED25519[0] || decoded[1] != MULTICODEC_ED25519[1]) return null
        return decoded.copyOfRange(MULTICODEC_ED25519.size, decoded.size)
    }
}

/**
 * The spoken fingerprint, §5: sixteen decimal digits in four groups of four —
 * the shape of a bank card number, which is a form people already know how to
 * read down a phone line.
 *
 * A `did:key` is 56 characters of mixed-case base58. Reading that aloud, to an
 * elderly resident, in Romanian, is not a thing that will happen.
 *
 * This is ~53 bits. An attacker wanting a key whose fingerprint matches a
 * specific neighbour's must grind roughly 2^53 keypairs — far beyond a dispute
 * about a water bill, far below a national adversary. That is the right place
 * to be for this threat model, and it is written down as a number so a later
 * reader can disagree with the number rather than with a feeling.
 */
public object Fingerprint {

    private const val DOMAIN = "lazi-fingerprint-v1:"
    private const val DIGITS = 16

    public fun of(did: String): String {
        val hash = sha256(DOMAIN.encodeToByteArray() + did.encodeToByteArray())
        var value = 0uL
        for (i in 0 until 8) value = (value shl 8) or (hash[i].toULong() and 0xFFuL)
        // The mod-10^16 bias against a uint64 is ~1e-16 and is ignored on purpose.
        val digits = (value % 10_000_000_000_000_000uL).toString().padStart(DIGITS, '0')
        return digits.chunked(4).joinToString(" ")
    }
}
