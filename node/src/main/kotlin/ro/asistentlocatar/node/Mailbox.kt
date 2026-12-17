package ro.asistentlocatar.node

/**
 * What the middle is allowed to know.
 *
 * An opaque mailbox id, opaque bytes, and when they arrived and expire. There is
 * deliberately no sender, no recipient, no address, no identity and no plaintext:
 * the service cannot attribute an entry to anyone even if it wanted to, and
 * cannot be compelled to produce what it never held.
 */
public data class MailboxEntry(
    val bytes: ByteArray,
    val receivedAtSeconds: Long,
    val expiresAtSeconds: Long,
) {
    override fun toString(): String = "MailboxEntry(redacted)"

    override fun equals(other: Any?): Boolean = other is MailboxEntry &&
        bytes.contentEquals(other.bytes) && receivedAtSeconds == other.receivedAtSeconds &&
        expiresAtSeconds == other.expiresAtSeconds

    override fun hashCode(): Int =
        bytes.contentHashCode() * 31 + receivedAtSeconds.hashCode() * 31 + expiresAtSeconds.hashCode()
}

/**
 * Result of a read-only `GET /m/{mailboxId}` snapshot (`relay-hardening-contract.md` §3).
 */
public data class CollectedMailbox(
    val entries: List<MailboxEntry>,
    val etag: String,
    val logHead: Long,
    val notModified: Boolean = false,
)

/**
 * Cryptographically verified blind-admission permit ready to be claimed atomically
 * inside `SqliteMailbox`'s publish transaction.
 */
public data class AdmissionClaim(
    val communityId: String,
    val epoch: Long,
    val messageDigest: String,
    val oldestEpoch: Long,
)

/**
 * A mailbox id is thirty-two hex characters, and this is the only definition of that.
 *
 * It matters *where* this is checked, not just that it is. Anything keyed on the
 * request path before validation — a rate-limit bucket, a counter, a cache — is
 * bounded in entries but not in bytes: the JDK's HTTP server accepts a request
 * line hundreds of kilobytes long, so ten thousand such keys is gigabytes held on
 * behalf of a caller who holds no mailbox id at all. Validate first, then key.
 */
public object MailboxId {
    public fun isValid(candidate: String): Boolean =
        ro.asistentlocatar.core.port.MailboxProtocol.MAILBOX_ID.matches(candidate)
}

public enum class MailboxRejection {
    DEVICE_AUTHORITY,
    EXPIRED_ATTEMPT,
    CLOCK_UNAVAILABLE,

    MALFORMED_ID, EMPTY, TOO_LARGE, MAILBOX_FULL, STORE_FULL,
    /** The mailbox or the store is at its byte budget, counted before custody. */
    MAILBOX_BYTES_FULL, STORE_BYTES_FULL,
    /** The operation id is not a usable name for a message. */
    MALFORMED_OPERATION,
    /** The same operation id already names different bytes. Never last-write-wins. */
    DIGEST_CONFLICT,

    /**
     * The bytes are not one of the frames this system seals -- card 0143.
     */
    MALFORMED_ENVELOPE,

    /**
     * Registration-gated mode (`LAZI_RELAY_REQUIRE_REGISTRATION=true`, card 0205)
     * refused a publish to an unregistered mailbox.
     */
    UNREGISTERED,

    /**
     * The blind-admission permit was already spent by a previous committed write
     * (checked atomically inside the publish transaction, card 0205).
     */
    ADMISSION_SPENT,

    /**
     * An authenticated writer on a protected route is over that route's request allowance.
     * Never returned before the writer authenticated (relay-hardening-contract, trial step for 0.13).
     */
    RATE_LIMITED,

    /**
     * Community requires a blind-admission permit (belt-and-suspenders check
     * inside the transaction closing any TOCTOU window if an admission key was
     * rotated/added concurrently).
     */
    ADMISSION_REQUIRED,
}

public sealed interface PublishResult {
    /**
     * The bytes are durably held, and [receipt] is the service's signed claim that
     * they are. Signed only after the commit: an assertion issued first would be
     * the service vouching for bytes a crash could still lose.
     */
    public data class Accepted(
        val receipt: ro.asistentlocatar.core.comms.CustodyReceipt,
        val expiresAtSeconds: Long,
        /** True when this operation was already held; the original claim is returned. */
        val duplicate: Boolean = false,
    ) : PublishResult

    public data class Refused(val reason: MailboxRejection) : PublishResult
}

/**
 * The mailbox contract.
 */
public interface MailboxStore {
    public fun publish(mailboxId: String, operationId: String, bytes: ByteArray): PublishResult
    public fun collect(mailboxId: String): List<MailboxEntry>
    public fun collectSnapshot(mailboxId: String, sinceLogPosition: Long? = null): CollectedMailbox {
        val entries = collect(mailboxId)
        val etag = if (entries.isEmpty()) "\"empty\"" else "\"c${entries.size}\""
        return CollectedMailbox(entries, etag, entries.size.toLong())
    }
    /** Return the matching headers alone when a poll already has this representation. */
    public fun collectConditionally(
        mailboxId: String,
        sinceLogPosition: Long?,
        matches: (String) -> Boolean,
    ): CollectedMailbox {
        val snapshot = collectSnapshot(mailboxId, sinceLogPosition)
        return if (matches(snapshot.etag)) snapshot.copy(entries = emptyList(), notModified = true) else snapshot
    }
    public fun size(): Int
    public fun isHealthy(): Boolean = true
}
