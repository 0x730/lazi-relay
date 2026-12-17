package ro.asistentlocatar.node

import ro.asistentlocatar.signing.AdmissionDecision
import ro.asistentlocatar.signing.AdmissionPublicKey
import ro.asistentlocatar.signing.classifyAdmissionEpoch
import ro.asistentlocatar.signing.parseAdmissionMessage
import java.security.MessageDigest

/** Why a presented token was not accepted. The wire name is [wireName]. */
public enum class AdmissionRefusal {
    FORGED,
    COMMUNITY,
    EXPIRED,
    NOT_YET,
    SPENT,
    ;

    public val wireName: String get() = name.lowercase()

    public val status: Int
        get() = when (this) {
            FORGED -> 401
            COMMUNITY -> 403
            EXPIRED -> 410
            NOT_YET -> 425
            SPENT -> 423
        }
}

/**
 * Pure in-memory verification outcome for a blind admission permit.
 *
 * Spending the digest happens atomically inside [SqliteMailbox.publishWithPolicy]
 * only after idempotency and quota checks pass (`relay-hardening-contract.md` §2).
 */
public sealed interface VerifiedAdmissionResult {
    public data object NotRequired : VerifiedAdmissionResult
    public data class Verified(val claim: AdmissionClaim) : VerifiedAdmissionResult
    public data class Refused(val refusal: AdmissionRefusal) : VerifiedAdmissionResult
}

/**
 * Verify a blind-admission header strictly in memory (zero DB writes).
 *
 * Publishes to a community's `pendingMailboxId` do not require an admission
 * permit (joiners do not hold one yet) and are bounded by the pending sub-quota.
 */
public fun verifyAdmission(
    community: RegisteredCommunity?,
    mailboxId: String,
    header: String?,
    nowSeconds: Long,
): VerifiedAdmissionResult {
    if (community == null) return VerifiedAdmissionResult.NotRequired
    if (community.pendingMailboxId != null && community.pendingMailboxId == mailboxId) {
        return VerifiedAdmissionResult.NotRequired
    }
    val modulus = community.admissionModulus ?: return VerifiedAdmissionResult.NotRequired
    val exponent = community.admissionExponent ?: return VerifiedAdmissionResult.NotRequired
    val key = AdmissionPublicKey.decode(modulus, exponent)
        ?: return VerifiedAdmissionResult.Refused(AdmissionRefusal.FORGED)
    val decoded = header?.let(::decodeAdmission)
        ?: return VerifiedAdmissionResult.Refused(AdmissionRefusal.FORGED)
    val (message, signature) = decoded
    val parsed = parseAdmissionMessage(message)
        ?: return VerifiedAdmissionResult.Refused(AdmissionRefusal.FORGED)
    if (parsed.communityId != community.communityId) {
        return VerifiedAdmissionResult.Refused(AdmissionRefusal.COMMUNITY)
    }
    if (!key.verify(message, signature)) {
        return VerifiedAdmissionResult.Refused(AdmissionRefusal.FORGED)
    }
    val nowEpoch = nowSeconds / 86_400
    when (classifyAdmissionEpoch(nowEpoch, parsed.epoch)) {
        AdmissionDecision.EXPIRED -> return VerifiedAdmissionResult.Refused(AdmissionRefusal.EXPIRED)
        AdmissionDecision.NOT_YET -> return VerifiedAdmissionResult.Refused(AdmissionRefusal.NOT_YET)
        AdmissionDecision.SPENT, AdmissionDecision.ACCEPTED -> Unit
    }
    val digest = MessageDigest.getInstance("SHA-256").digest(message)
        .joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }
    return VerifiedAdmissionResult.Verified(
        AdmissionClaim(
            communityId = community.communityId,
            epoch = parsed.epoch,
            messageDigest = digest,
            oldestEpoch = nowEpoch - 1,
        ),
    )
}

/**
 * Backward-compatible combined check + claim helper.
 */
public fun admit(
    community: RegisteredCommunity?,
    header: String?,
    nowSeconds: Long,
    store: SqliteMailbox,
): AdmissionRefusal? {
    val mailboxId = community?.mailboxId.orEmpty()
    return when (val checked = verifyAdmission(community, mailboxId, header, nowSeconds)) {
        VerifiedAdmissionResult.NotRequired -> null
        is VerifiedAdmissionResult.Refused -> checked.refusal
        is VerifiedAdmissionResult.Verified -> {
            val c = checked.claim
            if (!store.claimAdmission(c.communityId, c.epoch, c.messageDigest, c.oldestEpoch)) {
                AdmissionRefusal.SPENT
            } else {
                null
            }
        }
    }
}

public fun encodeAdmission(message: ByteArray, signature: ByteArray): String =
    ro.asistentlocatar.signing.encodeAdmission(message, signature)

public fun decodeAdmission(text: String): Pair<ByteArray, ByteArray>? =
    ro.asistentlocatar.signing.decodeAdmission(text)
