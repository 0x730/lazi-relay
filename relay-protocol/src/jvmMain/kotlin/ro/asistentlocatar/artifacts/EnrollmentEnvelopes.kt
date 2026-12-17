package ro.asistentlocatar.artifacts

import org.bouncycastle.crypto.hpke.HPKE
import ro.asistentlocatar.core.domain.EnrollmentEnvelopeContext

/**
 * Sealing and opening an enrollment envelope, for real.
 *
 * The framing, the `info` string and the associated data have been pinned in
 * `commonMain` since 0108 and exercised against both a Rust and a BouncyCastle
 * implementation in 0109 — **in tests**. Nothing in the app could seal anything,
 * which is why a resident joined by pasting rather than by asking.
 *
 * This is the missing half: the same profile, the same suite, called from
 * production. It holds no key and keeps no state — every secret is an argument,
 * and the caller is expected to have derived it rather than stored it.
 *
 * Suite: `X25519 / HKDF-SHA256 / AES-128-GCM`, base mode, matching
 * [EnrollmentEnvelopeProfile]'s header bytes. Changing it changes the header, so
 * the two cannot drift apart silently.
 */
public object EnrollmentEnvelopes {

    /** RFC 9180's ikm length for X25519, and the length of every seed here. */
    public const val IKM_BYTES: Int = 32

    private fun engine() =
        HPKE(HPKE.mode_base, HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM128)

    /**
     * The public half of the keypair [ikm] derives, per RFC 9180 `DeriveKeyPair`.
     *
     * Deterministic, which is the whole point: the private half is never stored
     * anywhere, and a phone restored from a backup re-derives both from the
     * household seed it already carries.
     */
    public fun publicKeyFromIkm(ikm: ByteArray): ByteArray {
        require(ikm.size == IKM_BYTES) { "An HPKE ikm is $IKM_BYTES bytes, got ${ikm.size}" }
        val engine = engine()
        return engine.serializePublicKey(engine.deriveKeyPair(ikm).public)
    }

    /**
     * Seal [plaintext] to [recipientPublicKey], framed for [context].
     *
     * The context is bound as associated data, so a frame moved to a different
     * invitation, community or recipient key fails to open rather than opening
     * into the wrong conversation.
     */
    public fun seal(
        context: EnrollmentEnvelopeContext,
        recipientPublicKey: ByteArray,
        plaintext: ByteArray,
    ): ByteArray {
        require(plaintext.size in 1..EnrollmentEnvelopeProfile.MAX_PLAINTEXT_BYTES) {
            "Enrollment plaintext out of range: ${plaintext.size}"
        }
        // The recipient key must be the one the context names. Sealing to a key
        // the context does not describe would produce a frame that authenticates
        // against a context nobody can reproduce.
        require(EnrollmentEnvelopeProfile.recipientKeyMatches(context, recipientPublicKey)) {
            "Recipient key does not match the enrollment context"
        }
        val engine = engine()
        val sender = engine.setupBaseS(
            engine.deserializePublicKey(recipientPublicKey),
            EnrollmentEnvelopeProfile.info(context),
        )
        return EnrollmentEnvelopeProfile.encode(
            context.direction,
            sender.encapsulation,
            sender.seal(EnrollmentEnvelopeProfile.aad(context), plaintext),
        )
    }

    /**
     * Open [frame] with the keypair [ikm] derives, or null.
     *
     * Null covers every way of not opening — wrong direction, wrong framing,
     * wrong key, altered ciphertext, altered context — deliberately without
     * saying which. A caller able to reach this is a caller who would otherwise
     * get an oracle over the context fields.
     */
    public fun open(
        context: EnrollmentEnvelopeContext,
        ikm: ByteArray,
        frame: ByteArray,
    ): ByteArray? {
        if (ikm.size != IKM_BYTES) return null
        val parsed = EnrollmentEnvelopeProfile.decode(context.direction, frame) ?: return null
        return try {
            val engine = engine()
            engine.setupBaseR(
                parsed.encapsulation,
                engine.deriveKeyPair(ikm),
                EnrollmentEnvelopeProfile.info(context),
            ).open(EnrollmentEnvelopeProfile.aad(context), parsed.ciphertext)
        } catch (failure: Exception) {
            // Every failure is the same failure to a caller.
            null
        }
    }
}
