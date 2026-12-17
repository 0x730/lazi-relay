package ro.asistentlocatar.signing

/**
 * The household's identity, §8: an opaque id over 16 random bytes, generated
 * once and then never re-derived.
 *
 * It is deliberately **not** the `did:key`. The key answers *which device
 * signed*; this answers *which household*. They are different questions the
 * moment one household has two devices — which is card 0022's caregiver case, a
 * child in another city managing an elderly parent's bills — and they come
 * apart again if a key is ever rotated.
 *
 * It is also deliberately not the display name. A name is a label: it gets
 * retyped, abbreviated, and spelled with cedillas instead of commas below, and
 * none of that should make someone a different household.
 *
 * Carried in `encrypted-backup-v4` alongside the signing seed, for the same
 * reason: a restore that invented a new one would silently make the household
 * someone else.
 */
@JvmInline
public value class HouseholdId private constructor(public val value: String) {

    override fun toString(): String = value

    public companion object {
        public const val RANDOM_BYTES: Int = 16

        public fun generate(): HouseholdId =
            HouseholdId(Base58.encode(randomBytes(RANDOM_BYTES)))

        /**
         * An id over bytes that were derived rather than drawn.
         *
         * The caller owns the unpredictability. [ComplexIdentity] is the only
         * one, and it gets its bytes from HKDF over the household seed, which
         * is where the randomness actually lives.
         */
        internal fun fromBytes(bytes: ByteArray): HouseholdId =
            HouseholdId(Base58.encode(bytes))

        /** Rehydrate a stored or received id. Returns null if it is not base58btc. */
        public fun parseOrNull(value: String): HouseholdId? {
            if (value.isEmpty()) return null
            val decoded = Base58.decodeOrNull(value) ?: return null
            return if (decoded.isEmpty()) null else HouseholdId(value)
        }

        /** Strict fixed-size form for new backup payloads; legacy wire parsing stays compatible. */
        public fun parseFixedLengthOrNull(value: String): HouseholdId? {
            if (value.length !in RANDOM_BYTES..22) return null
            val decoded = Base58.decodeOrNull(value) ?: return null
            return if (decoded.size == RANDOM_BYTES) HouseholdId(value) else null
        }
    }
}

/**
 * A water-meter reading, as the signed payload of §1.
 *
 * The signature covers this object — not the `#INDEX_APA` text that renders it.
 * That is the whole point: the message's emoji and its v1-versus-v2 decoration
 * are presentation, so a decorative `💧` cannot invalidate a signature, and a
 * verifier reconstructs this object from the parsed text before checking.
 *
 * [index] is a decimal **string**, never a number: §2 forbids JSON numbers in a
 * signed payload, and the type system here has no way to express one anyway.
 */
public data class ReadingPayload(
    val householdId: HouseholdId,
    val displayName: String,
    val month: String,
    val index: String,
) {
    public fun toSignedValue(): SignedValue = signedObject(
        "typ" to TYPE,
        "hid" to householdId.value,
        "id" to canonicalDisplayName(displayName),
        "luna" to month,
        "index" to index,
    )

    public companion object {
        public const val TYPE: String = "ro.asistentlocatar.reading.v1"

        private val WHITESPACE_RUN = Regex("""\s+""")

        /**
         * The display name exactly as the `#INDEX_APA` message renders it:
         * trimmed, with every run of whitespace collapsed to one space.
         *
         * Signing goes through this and so does verifying, so the two cannot
         * disagree about the bytes because one of them saw a double space.
         * It mirrors `WhatsAppIndexMessageGenerator.canonicalId`; the rule is
         * duplicated rather than shared because `shared-core` must not acquire a
         * dependency on this module, and `whatsapp-index-message-v3.md` is what
         * keeps the two honest.
         */
        public fun canonicalDisplayName(raw: String): String =
            raw.trim().replace(WHITESPACE_RUN, " ")
    }
}
