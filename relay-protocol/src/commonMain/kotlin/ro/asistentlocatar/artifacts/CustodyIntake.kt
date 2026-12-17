package ro.asistentlocatar.artifacts

import ro.asistentlocatar.core.comms.CustodyAssertion
import ro.asistentlocatar.signing.CanonicalDigest
import ro.asistentlocatar.signing.DidKey
import ro.asistentlocatar.signing.SignedStringRecord
import ro.asistentlocatar.signing.SignedValue
import ro.asistentlocatar.signing.SigningEnvelope
import ro.asistentlocatar.signing.Verification
import ro.asistentlocatar.signing.signedObject

/** Mapping only; the intake boundary owns every decision about a claim. */
public object CustodyPayloads {
    public const val ASSERTION_TYPE: String = "ro.asistentlocatar.node.custody-assertion.v1"

    public fun payloadOf(value: CustodyAssertion): SignedValue.Obj = signedObject(
        "typ" to ASSERTION_TYPE,
        "serviceDid" to value.serviceDid,
        "term" to value.term.toString(),
        "logPosition" to value.logPosition.toString(),
        "mailboxId" to value.mailboxId,
        "operationId" to value.operationId,
        "ciphertextDigest" to value.ciphertextDigest,
        "acceptedAt" to value.acceptedAtSeconds.toString(),
        "retentionExpiresAt" to value.retentionExpiresAtSeconds.toString(),
    )
}

/**
 * The last position a client accepted from a service, so a rollback is visible.
 *
 * A signature cannot tell you that an assertion is *current* — an old one stays
 * perfectly valid forever, which is exactly what makes replaying it attractive.
 * Only a position a client remembers can catch that.
 *
 * [acceptedAtSeconds] is the acceptance time the service signed for that position, or null
 * for a head remembered before it was kept (`relay-device-write-v1`, card 0240).
 */
public data class CustodyCursor(val term: Long, val logPosition: Long, val acceptedAtSeconds: Long? = null)

public sealed interface CustodyIntakeResult {
    public data class Accepted(val assertion: CustodyAssertion, val cursor: CustodyCursor) : CustodyIntakeResult {
        override fun toString(): String = "AcceptedCustody(redacted)"
    }

    /** The service contradicted itself or its own history; keep the evidence. */
    public data class Conflicting(val reason: CustodyConflict) : CustodyIntakeResult
    public data object Rejected : CustodyIntakeResult
}

public enum class CustodyConflict { REWOUND_POSITION, REPLAYED_POSITION, EARLIER_TERM }

/** Expectations come from what the client sent and what it already saw. */
public object CustodyIntake {
    private val fields: Set<String> = setOf("typ", "serviceDid", "term", "logPosition", "mailboxId",
        "operationId", "ciphertextDigest", "acceptedAt", "retentionExpiresAt")
    private val mailbox: Regex = Regex("[0-9a-f]{32}")
    private val digest: Regex = Regex("[0-9a-f]{64}")
    private val id: Regex = Regex("[A-Za-z0-9_-]{1,128}")
    private val number: Regex = Regex("0|[1-9][0-9]{0,18}")
    private val did: Regex = Regex("did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{1,60}")

    /**
     * @param seen the last cursor this client accepted from this service, or null
     * the first time. Supplying it is what turns a valid signature into a claim
     * about the present.
     *
     * A verified receipt ahead of [seen] is accepted. One behind or level with it is accepted
     * as proof that these bytes are held when the service signed it as accepted no later than
     * [seen] — the original assertion for a repeat whose first reply was lost — or when [seen]
     * has no acceptance time. Accepted later than [seen], it is a contradiction. The returned
     * cursor names the receipt's own place; remembering it never moves a head backward.
     */
    public fun inspect(
        assertion: ByteArray,
        detachedJws: String?,
        expectedServiceDid: String,
        expectedMailboxId: String,
        expectedOperationId: String,
        sentBytes: ByteArray,
        seen: CustodyCursor? = null,
    ): CustodyIntakeResult {
        if (assertion.size !in 1..SignedStringRecord.MAX_BYTES || detachedJws.isNullOrEmpty() ||
            detachedJws.length > 512 || detachedJws.any { it.code > 127 }) return CustodyIntakeResult.Rejected
        val values = SignedStringRecord.decodeOrNull(assertion.copyOf()) ?: return CustodyIntakeResult.Rejected
        if (values.keys != fields || values["typ"] != CustodyPayloads.ASSERTION_TYPE) return CustodyIntakeResult.Rejected

        val term = values.getValue("term").takeIf(number::matches)?.toLongOrNull() ?: return CustodyIntakeResult.Rejected
        val position = values.getValue("logPosition").takeIf(number::matches)?.toLongOrNull() ?: return CustodyIntakeResult.Rejected
        val acceptedAt = values.getValue("acceptedAt").takeIf(number::matches)?.toLongOrNull() ?: return CustodyIntakeResult.Rejected
        val expires = values.getValue("retentionExpiresAt").takeIf(number::matches)?.toLongOrNull() ?: return CustodyIntakeResult.Rejected
        val record = CustodyAssertion(
            serviceDid = values.getValue("serviceDid"), term = term, logPosition = position,
            mailboxId = values.getValue("mailboxId"), operationId = values.getValue("operationId"),
            ciphertextDigest = values.getValue("ciphertextDigest"),
            acceptedAtSeconds = acceptedAt, retentionExpiresAtSeconds = expires,
        )
        if (!canonicalDid(record.serviceDid) || !mailbox.matches(record.mailboxId) ||
            !id.matches(record.operationId) || !digest.matches(record.ciphertextDigest) ||
            expires <= acceptedAt) return CustodyIntakeResult.Rejected

        // A service may only make a claim about what this client actually sent.
        if (record.serviceDid != expectedServiceDid || record.mailboxId != expectedMailboxId ||
            record.operationId != expectedOperationId ||
            record.ciphertextDigest != CanonicalDigest.sha256Hex(sentBytes)) return CustodyIntakeResult.Rejected

        val payload = CustodyPayloads.payloadOf(record)
        val verified = SigningEnvelope.verifyRequired(detachedJws, payload, expectedServiceDid)
        if (verified !is Verification.Valid || verified.did != expectedServiceDid) return CustodyIntakeResult.Rejected

        // History last, and separately: these are contradictions by a service whose
        // signature is perfectly good, which is a different thing from a forgery and
        // is evidence worth preserving rather than discarding.
        //
        // Behind or level is not by itself a contradiction (`relay-device-write-v1`, card
        // 0240): the relay answers a repeat with the original assertion, and by then this
        // phone may have accepted later ones. Only the service's own signed times decide, so
        // a wrong phone clock cannot produce a contradiction. A fork at one position within
        // one second is not detected here.
        val laterThanSeen = seen?.acceptedAtSeconds?.let { acceptedAt > it } ?: false
        if (seen != null && laterThanSeen) {
            if (term < seen.term) return CustodyIntakeResult.Conflicting(CustodyConflict.EARLIER_TERM)
            if (term == seen.term && position < seen.logPosition) {
                return CustodyIntakeResult.Conflicting(CustodyConflict.REWOUND_POSITION)
            }
            if (term == seen.term && position == seen.logPosition) {
                return CustodyIntakeResult.Conflicting(CustodyConflict.REPLAYED_POSITION)
            }
        }
        return CustodyIntakeResult.Accepted(record, CustodyCursor(term, position, acceptedAt))
    }

    private fun canonicalDid(value: String): Boolean =
        did.matches(value) && DidKey.decodeOrNull(value)?.let { DidKey.encode(it) == value } == true
}
