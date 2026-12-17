package ro.asistentlocatar.node

/**
 * A token bucket per mailbox, held in memory and never written down.
 *
 * **Keyed on the mailbox, not the caller.** The obvious rate limit keys on source
 * address, and it is the one thing this service must not do: an IP is the single
 * most identifying value a relay could hold, and a blind store that quietly keeps
 * a rate-limit table of addresses has undone itself. A mailbox id identifies a
 * conversation, not a person, and a publisher already has to know one to reach it.
 *
 * What that buys and what it does not: a flood against one mailbox is bounded,
 * and a flood spread across many *valid* mailbox ids is not. That is an acceptable
 * trade because a mailbox id is a capability an attacker must first be given — a
 * claim that only holds because [MailboxService] validates the id before this is
 * ever called, so a key here is a profile letter and thirty-two bytes, nothing longer. The
 * honest alternative — recognising the sender — is the property we are protecting.
 *
 * Deliberately ephemeral. It is a control, not a record: a restart forgets every
 * bucket, which costs a moment's protection and means there is nothing to
 * disclose, subpoena or leak.
 *
 * **Two profiles, two buckets.** A legacy mailbox and a protected route of the same
 * address never share an allowance (relay-hardening-contract, trial step for 0.13).
 * A route's bucket is charged only after the request authenticated, so a caller
 * without a credential cannot spend what the building's own phones need.
 */
public class RateLimiter(
    private val now: () -> Long,
    private val burst: Int = 30,
    private val refillPerSecond: Double = 1.0,
    private val maxTrackedMailboxes: Int = 10_000,
) {
    private data class Bucket(var tokens: Double, var updatedAt: Long)

    // Access-ordered: `keys.first()` is then the least recently *used* bucket.
    // Insertion order would evict the longest-established publisher first and keep
    // an id invented a second ago — discarding protection exactly where it is earned.
    private val buckets = LinkedHashMap<String, Bucket>(16, 0.75f, true)
    private val lock = Any()

    init {
        require(burst in 1..10_000 && refillPerSecond > 0.0 && maxTrackedMailboxes in 1..1_000_000)
    }

    /** A legacy `/m/` request. @return true when this request may proceed. */
    public fun allow(mailboxId: String): Boolean = take(LEGACY, mailboxId)

    /** An authenticated request on a protected `/r/1/` route. @return true when it may proceed. */
    public fun allowRoute(route: String): Boolean = take(ROUTE, route)

    private fun take(profile: Char, mailboxId: String): Boolean = synchronized(lock) {
        require(MailboxId.isValid(mailboxId)) { "A bucket is keyed on a validated mailbox id" }
        val key = "$profile$mailboxId"
        val instant = now()
        val bucket = buckets[key] ?: Bucket(burst.toDouble(), instant).also {
            // Bounded in entries, and in bytes because the caller validated the id
            // first. The least recently used entry is dropped, which at worst
            // restores a full bucket to someone — never denies a legitimate publisher.
            if (buckets.size >= maxTrackedMailboxes) {
                buckets.remove(buckets.keys.first())
            }
            buckets[key] = it
        }
        val elapsed = (instant - bucket.updatedAt).coerceAtLeast(0)
        bucket.tokens = minOf(burst.toDouble(), bucket.tokens + elapsed * refillPerSecond)
        bucket.updatedAt = instant
        if (bucket.tokens < 1.0) return false
        bucket.tokens -= 1.0
        true
    }

    public fun tracked(): Int = synchronized(lock) { buckets.size }

    private companion object {
        const val LEGACY = 'm'
        const val ROUTE = 'r'
    }
}
