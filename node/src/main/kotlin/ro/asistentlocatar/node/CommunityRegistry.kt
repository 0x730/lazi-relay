package ro.asistentlocatar.node

import ro.asistentlocatar.core.port.MailboxProtocol

/** What the relay knows about a community: enough to verify admission, and no more. */
public data class RegisteredCommunity(
    val communityId: String,
    val issuerDid: String,
    val mailboxId: String,
    val registeredAtSeconds: Long,
    val admissionModulus: String? = null,
    val admissionExponent: String? = null,
    val pendingMailboxId: String? = null,
    val moduleMailboxIds: List<String> = emptyList(),
)

public enum class RegistrationRejection {
    MALFORMED_COMMUNITY_ID,
    MALFORMED_ISSUER,
    MALFORMED_MAILBOX,
    MALFORMED_ADMISSION_KEY,

    /** Another community already owns this mailbox (or pendingMailbox equals mailboxId). */
    MAILBOX_TAKEN,
}

public sealed interface RegistrationResult {
    public data class Registered(val community: RegisteredCommunity) : RegistrationResult
    public data class Refused(val reason: RegistrationRejection) : RegistrationResult
}

/**
 * The communities this relay carries (`relay-hardening-contract.md` §4).
 */
public class CommunityRegistry(
    private val store: SqliteMailbox,
    private val now: () -> Long,
    /**
     * Bytes one community may hold across every mailbox it owns (main + pending).
     */
    public val maxBytesPerCommunity: Long = 32L * 1024 * 1024,
) {
    private val communityId = Regex("[A-Za-z0-9_-]{1,128}")
    private val did = Regex("did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{1,60}")

    public fun register(
        communityId: String,
        issuerDid: String,
        mailboxId: String,
        admissionModulus: String? = null,
        admissionExponent: String? = null,
        pendingMailboxId: String? = null,
        moduleMailboxIds: List<String> = emptyList(),
    ): RegistrationResult {
        if (!this.communityId.matches(communityId)) {
            return RegistrationResult.Refused(RegistrationRejection.MALFORMED_COMMUNITY_ID)
        }
        if (!did.matches(issuerDid)) {
            return RegistrationResult.Refused(RegistrationRejection.MALFORMED_ISSUER)
        }
        if (!MailboxProtocol.MAILBOX_ID.matches(mailboxId)) {
            return RegistrationResult.Refused(RegistrationRejection.MALFORMED_MAILBOX)
        }
        if (pendingMailboxId != null) {
            if (!MailboxProtocol.MAILBOX_ID.matches(pendingMailboxId)) {
                return RegistrationResult.Refused(RegistrationRejection.MALFORMED_MAILBOX)
            }
            if (pendingMailboxId == mailboxId) {
                return RegistrationResult.Refused(RegistrationRejection.MALFORMED_MAILBOX)
            }
        }
        if (moduleMailboxIds.size > MAX_MODULE_MAILBOXES) {
            return RegistrationResult.Refused(RegistrationRejection.MALFORMED_MAILBOX)
        }
        val seenModuleIds = mutableSetOf<String>()
        for (modId in moduleMailboxIds) {
            if (!MailboxProtocol.MAILBOX_ID.matches(modId) ||
                modId == mailboxId ||
                modId == pendingMailboxId ||
                !seenModuleIds.add(modId)
            ) {
                return RegistrationResult.Refused(RegistrationRejection.MALFORMED_MAILBOX)
            }
        }
        if ((admissionModulus == null) != (admissionExponent == null)) {
            return RegistrationResult.Refused(RegistrationRejection.MALFORMED_ADMISSION_KEY)
        }
        if (admissionModulus != null &&
            ro.asistentlocatar.signing.AdmissionPublicKey.decode(admissionModulus, admissionExponent!!) == null
        ) {
            return RegistrationResult.Refused(RegistrationRejection.MALFORMED_ADMISSION_KEY)
        }
        val community = RegisteredCommunity(
            communityId = communityId,
            issuerDid = issuerDid,
            mailboxId = mailboxId,
            registeredAtSeconds = now(),
            admissionModulus = admissionModulus,
            admissionExponent = admissionExponent,
            pendingMailboxId = pendingMailboxId,
            moduleMailboxIds = moduleMailboxIds.toList(),
        )
        if (!store.registerCommunityAtomic(community)) {
            return RegistrationResult.Refused(RegistrationRejection.MAILBOX_TAKEN)
        }
        return RegistrationResult.Registered(community)
    }

    public companion object {
        /** `relay-hardening-contract.md` §4 item 4 / `community-modules-v1.md` §2: at most 4 distinct module mailboxes per community. */
        public const val MAX_MODULE_MAILBOXES: Int = 4
    }

    public fun find(communityId: String): RegisteredCommunity? = store.community(communityId)

    public fun forMailbox(mailboxId: String): RegisteredCommunity? = store.communityForMailbox(mailboxId)

    /** Every community, for the operator's own accounting. Never exposed to a publisher. */
    public fun all(): List<RegisteredCommunity> = store.allCommunities()

    /**
     * Whether this community has room for [additionalBytes] across main + pending mailboxes.
     */
    public fun hasRoom(mailboxId: String, additionalBytes: Int): Boolean {
        val community = store.communityForMailbox(mailboxId) ?: return true
        return store.bytesInCommunity(community.communityId) + additionalBytes <= maxBytesPerCommunity
    }
}
