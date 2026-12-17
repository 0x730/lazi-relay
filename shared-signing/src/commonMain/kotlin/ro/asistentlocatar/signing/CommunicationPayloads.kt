package ro.asistentlocatar.signing

/**
 * The four signed payloads of `communication-artifacts-v1.md` §6.
 *
 * They follow [ReadingPayload]: the signature covers the **artifact**, not the
 * `#ANUNT` / `#SONDAJ` / `#VOT` / `#REZULTAT` text that renders it. A verifier
 * parses the message back into one of these, canonicalises it again and checks
 * the detached JWS, so decoration, line order and the offset a timestamp was
 * written in are all free to change.
 *
 * Nothing here takes a date-time library. `commonMain` in this module has no
 * dependencies at all — the format is a string format — so the two shapes a
 * payload may carry are value types that **refuse** anything else, and the
 * conversion from a phone's `Instant` belongs to the caller that already has a
 * clock. A caller who forgets it gets null rather than a signature no other
 * implementation can reproduce.
 */

/** An instant in the one form a payload may carry: UTC, whole seconds, `Z`. */
@JvmInline
public value class CanonicalInstant private constructor(public val value: String) {

    override fun toString(): String = value

    public companion object {
        private val SHAPE = Regex("""\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z""")

        public fun parseOrNull(value: String): CanonicalInstant? =
            if (SHAPE.matches(value)) CanonicalInstant(value) else null
    }
}

/** A calendar date, `YYYY-MM-DD`. `#ANUNT`'s `termen` is a day, not a moment. */
@JvmInline
public value class CanonicalDate private constructor(public val value: String) {

    override fun toString(): String = value

    public companion object {
        private val SHAPE = Regex("""\d{4}-\d{2}-\d{2}""")

        public fun parseOrNull(value: String): CanonicalDate? =
            if (SHAPE.matches(value)) CanonicalDate(value) else null
    }
}

/** `#ANUNT`. */
public data class AnnouncementPayload(
    val id: String,
    val householdId: HouseholdId,
    val displayName: String,
    val title: String,
    val text: String,
    val deadline: CanonicalDate? = null,
    val document: String? = null,
) {
    public fun toSignedValue(): SignedValue = payload(
        "typ" to text(TYPE),
        "hid" to text(householdId.value),
        "id" to text(id),
        "de-la" to text(ReadingPayload.canonicalDisplayName(displayName)),
        "titlu" to text(title),
        "text" to text(this.text),
        "termen" to text(deadline?.value),
        "doc" to text(document),
    )

    public companion object {
        public const val TYPE: String = "ro.asistentlocatar.announcement.v1"
    }
}

/** `#SONDAJ`. */
public data class PollPayload(
    val id: String,
    val householdId: HouseholdId,
    val displayName: String,
    val question: String,
    val options: List<String>,
    val deadline: CanonicalInstant? = null,
    /** The wire value of the eligibility rule, or null when the message states none. */
    val eligibility: String? = null,
) {
    public fun toSignedValue(): SignedValue = payload(
        "typ" to text(TYPE),
        "hid" to text(householdId.value),
        "id" to text(id),
        "de-la" to text(ReadingPayload.canonicalDisplayName(displayName)),
        "intrebare" to text(question),
        // An array, because an option's meaning is its position. One key per
        // option would leave a verifier to infer that from the key names.
        "optiuni" to SignedValue.Arr(options.map { SignedValue.Text(it) }),
        "termen" to text(deadline?.value),
        "eligibilitate" to text(eligibility),
    )

    public companion object {
        public const val TYPE: String = "ro.asistentlocatar.poll.v1"
    }
}

/**
 * `#VOT` — the payload this whole family exists for.
 *
 * A ballot claiming to come from a household is trivially forged in a chat
 * group, so every field a counter uses is inside the signature: which poll,
 * which household, which option, and when.
 */
public data class BallotPayload(
    val pollId: String,
    val householdId: HouseholdId,
    val displayName: String,
    val option: Int,
    val castAt: CanonicalInstant,
) {
    public fun toSignedValue(): SignedValue = payload(
        "typ" to text(TYPE),
        "sondaj" to text(pollId),
        "hid" to text(householdId.value),
        "id" to text(ReadingPayload.canonicalDisplayName(displayName)),
        // A decimal string. §2 of the envelope allows no JSON number, and the
        // option is a choice rather than a quantity in any case.
        "optiune" to text(option.toString()),
        "la" to text(castAt.value),
    )

    public companion object {
        public const val TYPE: String = "ro.asistentlocatar.ballot.v1"
    }
}

/** `#REZULTAT` — a claim by its issuer, signed so that the claim is attributable. */
public data class ResultPayload(
    val pollId: String,
    val householdId: HouseholdId,
    val displayName: String,
    val rule: String,
    val counts: Map<Int, Int>,
    val eligible: Int? = null,
    val counted: Int? = null,
    val late: Int? = null,
    val invalid: Int? = null,
) {
    public fun toSignedValue(): SignedValue = payload(
        "typ" to text(TYPE),
        "sondaj" to text(pollId),
        "hid" to text(householdId.value),
        "de-la" to text(ReadingPayload.canonicalDisplayName(displayName)),
        "regula" to text(rule),
        // An object rather than an array: a tally is sparse — an option nobody
        // chose renders as no line at all — and an array would have to invent a
        // zero to hold its place. The keys are option numbers as strings, and
        // JCS sorts them by UTF-16 code unit, so "10" comes before "2". That is
        // the one place an implementation reaching for numeric order would
        // disagree with every other, and it would disagree silently.
        "optiuni" to SignedValue.Obj(
            counts.entries.associate { (option, count) ->
                option.toString() to SignedValue.Text(count.toString())
            },
        ),
        "eligibili" to text(eligible?.toString()),
        "numarate" to text(counted?.toString()),
        "tarzii" to text(late?.toString()),
        "invalide" to text(invalid?.toString()),
    )

    public companion object {
        public const val TYPE: String = "ro.asistentlocatar.result.v1"
    }
}

/**
 * A payload object.
 *
 * **A null field is omitted, never emitted as an empty string** — §6's rule.
 * The two canonicalise to different bytes, so a verifier that guessed wrong
 * would see tampering where there is none. The order the fields are written in
 * here is the message's; canonicalisation sorts them.
 */
private fun payload(vararg pairs: Pair<String, SignedValue?>): SignedValue.Obj =
    SignedValue.Obj(pairs.mapNotNull { (key, value) -> value?.let { key to it } }.toMap())

private fun text(value: String?): SignedValue? = value?.let { SignedValue.Text(it) }
