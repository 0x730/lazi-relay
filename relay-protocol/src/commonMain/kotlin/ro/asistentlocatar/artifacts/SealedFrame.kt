package ro.asistentlocatar.artifacts

import ro.asistentlocatar.core.domain.EnrollmentEnvelopeDirection

/**
 * Are these bytes one of the frames this system seals?
 *
 * The relay's whole question, and the only one it is allowed to ask. It holds one
 * community's notices and another community's join requests through the same
 * route and must not be able to tell which mailbox is which, so it cannot check
 * *a* frame — it checks that the bytes are one of the three shapes anything here
 * ever produces.
 *
 * **This is a shape check.** The relay cannot tell good ciphertext from 64 KiB of
 * noise wearing a correct header, and a client determined to publish a readable
 * sentence can still wrap one in a valid header. What this stops is the thing
 * that actually happened on 2026-09-13: a client that simply did not seal, and
 * a relay that stored what it was handed.
 *
 * Every header byte here is read back through the profile that wrote it rather
 * than restated. Restating them is how the two halves drift, and this repository
 * has already paid for that once — see [ro.asistentlocatar.core.port.MailboxProtocol].
 */
public object SealedFrame {

    private val enrollmentDirections =
        listOf(EnrollmentEnvelopeDirection.REQUEST, EnrollmentEnvelopeDirection.RESPONSE)

    public fun isSealed(bytes: ByteArray): Boolean =
        CommunityEnvelopeProfile.decode(bytes) != null ||
            enrollmentDirections.any { EnrollmentEnvelopeProfile.decode(it, bytes) != null }
}
