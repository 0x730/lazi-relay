package ro.asistentlocatar.artifacts

import ro.asistentlocatar.core.domain.EnrollmentEnvelopeContext
import ro.asistentlocatar.core.domain.EnrollmentEnvelopeDirection
import ro.asistentlocatar.signing.CanonicalDigest
import ro.asistentlocatar.signing.Jcs
import ro.asistentlocatar.signing.signedObject

/** Parsed framing only. Ciphertext authentication and signed-payload intake are separate checks. */
public data class UnverifiedEnrollmentEnvelope(val encapsulation: ByteArray, val ciphertext: ByteArray) {
    override fun toString(): String = "UnverifiedEnrollmentEnvelope(redacted)"
}

/** Candidate framing/context profile; implements no cryptographic primitive or key custody. */
public object EnrollmentEnvelopeProfile {
    public const val MAX_PLAINTEXT_BYTES: Int = 65536
    public const val MAX_FRAME_BYTES: Int = 65596
    private val invitationId: Regex = Regex("[0-9a-f]{32}")
    private val digest: Regex = Regex("[0-9a-f]{64}")
    private val communityId: Regex = Regex("[A-Za-z0-9_-]{1,128}")

    public fun info(context: EnrollmentEnvelopeContext): ByteArray {
        require(wellFormed(context)) { "Invalid enrollment envelope context" }
        return when (context) {
            is EnrollmentEnvelopeContext.Request -> "ro.asistentlocatar.enrollment.hpke.v1"
            is EnrollmentEnvelopeContext.Response -> "ro.asistentlocatar.enrollment.response.hpke.v1"
        }.encodeToByteArray()
    }

    public fun aad(context: EnrollmentEnvelopeContext): ByteArray {
        require(wellFormed(context)) { "Invalid enrollment envelope context" }
        val payload = when (context) {
            is EnrollmentEnvelopeContext.Request -> signedObject("communityId" to context.communityId,
                "invitationId" to context.invitationId, "requestKeyId" to context.recipientKeyId)
            is EnrollmentEnvelopeContext.Response -> signedObject("invitationId" to context.invitationId,
                "replyKeyId" to context.recipientKeyId, "requestDigest" to context.requestDigest)
        }
        return Jcs.canonicalize(payload)
    }

    public fun recipientKeyMatches(context: EnrollmentEnvelopeContext, publicKey: ByteArray): Boolean =
        wellFormed(context) && publicKey.size == 32 && CanonicalDigest.sha256Hex(publicKey) == context.recipientKeyId

    public fun encode(direction: EnrollmentEnvelopeDirection, encapsulation: ByteArray, ciphertext: ByteArray): ByteArray {
        require(encapsulation.size == 32 && ciphertext.size in 17..65552) { "Invalid enrollment envelope sizes" }
        return header(direction) + encapsulation + ciphertext
    }

    public fun decode(direction: EnrollmentEnvelopeDirection, bytes: ByteArray): UnverifiedEnrollmentEnvelope? {
        if (bytes.size !in 61..MAX_FRAME_BYTES) return null
        val expected = header(direction)
        if (expected.indices.any { bytes[it] != expected[it] }) return null
        return UnverifiedEnrollmentEnvelope(bytes.copyOfRange(12, 44), bytes.copyOfRange(44, bytes.size))
    }

    private fun header(direction: EnrollmentEnvelopeDirection): ByteArray =
        byteArrayOf(76, 65, 90, 69, 1, direction.wireValue.toByte(), 0, 32, 0, 1, 0, 1)

    private fun wellFormed(context: EnrollmentEnvelopeContext): Boolean =
        invitationId.matches(context.invitationId) && digest.matches(context.recipientKeyId) && when (context) {
            is EnrollmentEnvelopeContext.Request -> communityId.matches(context.communityId)
            is EnrollmentEnvelopeContext.Response -> digest.matches(context.requestDigest)
        }
}
