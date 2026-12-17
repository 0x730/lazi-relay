package ro.asistentlocatar.core.domain

public enum class EnrollmentEnvelopeDirection(public val wireValue: Int) { REQUEST(1), RESPONSE(2) }

/** Expected context from authenticated local enrollment state, never a trust claim from the frame. */
public sealed interface EnrollmentEnvelopeContext {
    public val invitationId: String
    public val recipientKeyId: String
    public val direction: EnrollmentEnvelopeDirection

    public data class Request(
        override val invitationId: String, val communityId: String, override val recipientKeyId: String,
    ) : EnrollmentEnvelopeContext {
        override val direction: EnrollmentEnvelopeDirection = EnrollmentEnvelopeDirection.REQUEST
        override fun toString(): String = "EnrollmentRequestContext(redacted)"
    }
    public data class Response(
        override val invitationId: String, val requestDigest: String, override val recipientKeyId: String,
    ) : EnrollmentEnvelopeContext {
        override val direction: EnrollmentEnvelopeDirection = EnrollmentEnvelopeDirection.RESPONSE
        override fun toString(): String = "EnrollmentResponseContext(redacted)"
    }
}
