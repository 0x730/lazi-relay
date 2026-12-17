package ro.asistentlocatar.signing

/**
 * The four things this module cannot do in pure common Kotlin.
 *
 * Everything else — canonicalisation, base58, base64url, `did:key`, the
 * fingerprint, the envelope shape — is platform-free on purpose, because the
 * format is the asset and the format should not need a platform to be true.
 */

/** Unicode NFC. Common Kotlin has no normaliser; §3 of the contract needs one. */
internal expect fun normalizeNfc(text: String): String

internal expect fun sha256(bytes: ByteArray): ByteArray

/** RFC 8032 Ed25519: the 32-byte public key for a 32-byte private seed. */
internal expect fun ed25519PublicKey(seed: ByteArray): ByteArray

/** RFC 8032 Ed25519 signature: raw 64 bytes, no framing of any kind. */
internal expect fun ed25519Sign(seed: ByteArray, message: ByteArray): ByteArray

internal expect fun ed25519Verify(
    publicKey: ByteArray,
    message: ByteArray,
    signature: ByteArray,
): Boolean

/** Cryptographically secure random bytes, for key generation. */
internal expect fun randomBytes(size: Int): ByteArray
