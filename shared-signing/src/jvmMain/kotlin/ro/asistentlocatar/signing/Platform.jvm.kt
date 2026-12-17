package ro.asistentlocatar.signing

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.Normalizer

internal actual fun normalizeNfc(text: String): String =
    Normalizer.normalize(text, Normalizer.Form.NFC)

internal actual fun sha256(bytes: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-256").digest(bytes)

private val secureRandom = SecureRandom()

internal actual fun randomBytes(size: Int): ByteArray =
    ByteArray(size).also(secureRandom::nextBytes)

/*
 * BouncyCastle rather than Tink, and the reasoning is on card 0060.
 *
 * The short form: `app-android` builds with `isMinifyEnabled = false`, so the
 * whole of bcprov 1.72 is already unpacked in the APK behind `pdfbox-android`
 * -- these very classes ship today, merely unreferenced -- while Tink would add
 * a new artifact on top of card 0050's hard-won 12.32 MB. Tink also assumes
 * Tink on both ends: its default variant prepends a 5-byte output prefix that
 * makes signatures unverifiable by anything else, and getting raw key material
 * out needs `InsecureSecretKeyAccess`. A library that must have its own safety
 * opinions switched off to fit the job is the wrong library.
 *
 * What matters here is that `Ed25519Signer` produces a raw 64-byte RFC 8032
 * signature with no framing, and that these parameter types hand back raw
 * 32-byte keys -- exactly the currency `did:key` and the committed vectors are
 * written in.
 */

internal actual fun ed25519PublicKey(seed: ByteArray): ByteArray =
    Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded

internal actual fun ed25519Sign(seed: ByteArray, message: ByteArray): ByteArray {
    val signer = Ed25519Signer()
    signer.init(true, Ed25519PrivateKeyParameters(seed, 0))
    signer.update(message, 0, message.size)
    return signer.generateSignature()
}

/*
 * The only call in this module that is handed bytes a stranger chose. The
 * public key comes out of the `kid` of a protected header and the signature
 * out of the third segment; both belong to whoever sent the artifact.
 *
 * Whether the provider answers "false" or throws for a key that is not a point
 * on the curve is the provider's business, and it changes between versions:
 * bcprov 1.72 returns false for a low-order or non-canonical public key, while
 * 1.85.2 rejects it from the `Ed25519PublicKeyParameters` constructor with an
 * `IllegalArgumentException`. Measured, not assumed -- see
 * `experiments/release-assurance/results.json`. A wrong-length key throws in
 * both, one with `ArrayIndexOutOfBoundsException` and one with
 * `IndexOutOfBoundsException`.
 *
 * A verifier that propagates that difference makes a dependency bump decide
 * whether a hostile artifact yields a verdict or takes down the screen reading
 * it. So the answer is the same either way: input this function cannot verify
 * did not verify. `RuntimeException` and not `Throwable`, because an
 * `OutOfMemoryError` is not a failed signature and must not be reported as one.
 */
internal actual fun ed25519Verify(
    publicKey: ByteArray,
    message: ByteArray,
    signature: ByteArray,
): Boolean = try {
    val verifier = Ed25519Signer()
    verifier.init(false, Ed25519PublicKeyParameters(publicKey, 0))
    verifier.update(message, 0, message.size)
    verifier.verifySignature(signature)
} catch (_: RuntimeException) {
    false
}
