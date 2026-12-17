package ro.asistentlocatar.artifacts

import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.math.ec.rfc7748.X25519

/**
 * Sealing an artifact to a community, and opening one.
 *
 * The same suite, the same provider and the same shape as [EnrollmentEnvelopes],
 * which is the point: one qualified primitive rather than two. It holds no key
 * and keeps no state — the secret is an argument, and the caller reads it from
 * the community's own row inside the vault.
 *
 * **The community secret is the 32-byte HPKE ikm**, not a serialized private
 * key. One representation travels, is stored and is used: an administrator
 * derives it from their household seed, a resident is given it inside a sealed
 * grant, and both sides get the public half back out of it by the same RFC 9180
 * `DeriveKeyPair` the enrollment keys already use.
 */
public object CommunityEnvelopes {

    /** RFC 9180's ikm length for X25519, and the length of every seed here. */
    public const val IKM_BYTES: Int = 32

    private fun engine() =
        HPKE(HPKE.mode_base, HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM128)

    /**
     * The public half of the community keypair [ikm] derives.
     *
     * Delegated rather than repeated: the derivation is RFC 9180's and does not
     * know what the key is for, so a second copy of it could only be a second
     * chance to get it wrong.
     */
    public fun publicKeyFromIkm(ikm: ByteArray): ByteArray = EnrollmentEnvelopes.publicKeyFromIkm(ikm)

    /**
     * Seal [plaintext] to [communityPublicKey], bound to [communityId].
     *
     * Anyone holding the public key can do this, including someone who was
     * forwarded an invitation and never joined. That is not a defect of the
     * envelope: membership is decided by an administrator's signature, and
     * authorship by the signature inside the plaintext.
     */
    public fun seal(communityId: String, communityPublicKey: ByteArray, plaintext: ByteArray): ByteArray {
        require(plaintext.size in 1..CommunityEnvelopeProfile.MAX_PLAINTEXT_BYTES) {
            "Community plaintext out of range: ${plaintext.size}"
        }
        require(communityPublicKey.size == 32) { "A community key is 32 bytes" }
        val engine = engine()
        val sender = engine.setupBaseS(
            engine.deserializePublicKey(communityPublicKey),
            CommunityEnvelopeProfile.info(),
        )
        return CommunityEnvelopeProfile.encode(
            sender.encapsulation,
            sender.seal(CommunityEnvelopeProfile.aad(communityId), plaintext),
        )
    }

    /**
     * Whether [publicKey] is an X25519 key a seal can use: 32 bytes that are not
     * a point of small order.
     *
     * RFC 7748 §6.1: an agreement with a small-order point is all zero whatever
     * the scalar, so a trial agreement with a fixed clamped scalar finds every
     * one of them, including the encodings with bit 255 set. [seal] throws on
     * such a key (SEC-15). A sender asks this first, and a receiver never lists
     * an announced key that fails it.
     */
    public fun acceptsRecipient(publicKey: ByteArray): Boolean {
        if (publicKey.size != X25519.POINT_SIZE) return false
        val shared = ByteArray(X25519.POINT_SIZE)
        return X25519.calculateAgreement(trialScalar, 0, publicKey, 0, shared, 0)
    }

    /** Any fixed scalar; clamping makes it a multiple of the cofactor. Not a key. */
    private val trialScalar: ByteArray = ByteArray(X25519.SCALAR_SIZE) { 0x5a }.also { X25519.clampPrivateKey(it) }

    /**
     * Open [frame] with the keypair [ikm] derives, or null.
     *
     * Null covers every way of not opening — wrong framing, wrong community,
     * wrong key, altered ciphertext — deliberately without saying which. A
     * mailbox is collected wholesale and holds whatever anyone put there, so the
     * caller sees "not for us" and nothing finer.
     */
    public fun open(communityId: String, ikm: ByteArray, frame: ByteArray): ByteArray? {
        if (ikm.size != IKM_BYTES) return null
        val parsed = CommunityEnvelopeProfile.decode(frame) ?: return null
        return try {
            val engine = engine()
            engine.setupBaseR(
                parsed.encapsulation,
                engine.deriveKeyPair(ikm),
                CommunityEnvelopeProfile.info(),
            ).open(CommunityEnvelopeProfile.aad(communityId), parsed.ciphertext)
        } catch (failure: Exception) {
            // Every failure is the same failure to a caller.
            null
        }
    }
}
