package ro.asistentlocatar.signing

/**
 * A JSON value that is legal inside a **signed** payload.
 *
 * The `signing-envelope-v1` contract (§2) forbids JSON numbers,
 * `true`, `false` and `null` in a signed payload: the ECMAScript number clause
 * of RFC 8785 is the hardest part of JCS to reimplement and the likeliest place
 * for two implementations to disagree, and a meter index is a decimal quantity
 * rather than a binary float.
 *
 * The contract says an implementation MUST reject such a payload rather than
 * serialise it. This type rejects it *at compile time* — a number is simply not
 * representable — which is the strongest available form of that rule. Runtime
 * rejection still exists where untrusted shapes actually arrive: the reader
 * that parses arbitrary JSON, used to run the published JCS vectors.
 */
public sealed interface SignedValue {
    public data class Text(val value: String) : SignedValue
    public data class Obj(val entries: Map<String, SignedValue>) : SignedValue
    public data class Arr(val items: List<SignedValue>) : SignedValue
}

/** Convenience for the common flat `{"a":"b"}` shape. */
public fun signedObject(vararg pairs: Pair<String, String>): SignedValue.Obj =
    SignedValue.Obj(pairs.associate { (key, value) -> key to SignedValue.Text(value) })

/**
 * RFC 8785 (JCS) canonicalisation over the subset above, plus the one rule this
 * contract adds on top of JCS (§3): **NFC normalisation, before sorting.**
 *
 * JCS deliberately does not normalise Unicode — its own `unicode` test vector
 * exists to prove it. For a Romanian contract that is a live hazard: `ă`, `î`
 * and `â` can each be typed precomposed or decomposed, and an Android keyboard,
 * a Windows paste and a spreadsheet export do not agree. Two identifiers that
 * are identical on screen would otherwise sign to different bytes and fail
 * verification looking exactly like tampering.
 */
public object Jcs {

    public fun canonicalize(value: SignedValue): ByteArray =
        StringBuilder().also { write(value, it) }.toString().encodeToByteArray()

    private fun write(value: SignedValue, out: StringBuilder) {
        when (value) {
            is SignedValue.Text -> writeString(value.value, out)

            is SignedValue.Arr -> {
                out.append('[')
                value.items.forEachIndexed { index, item ->
                    if (index > 0) out.append(',')
                    write(item, out)
                }
                out.append(']')
            }

            is SignedValue.Obj -> {
                // Normalise FIRST, then sort. Normalisation can change the sort
                // order: NFC decomposes U+FB33 to U+05D3 U+05BC (it is on the
                // Unicode composition-exclusion list, so NFC does not put it
                // back), which moves that key from after `€` to before it.
                // Sorting first and normalising after gives a different, wrong
                // answer — the vendored `weird` vector is what catches it.
                val normalised = value.entries
                    .map { (key, item) -> normalizeNfc(key) to item }
                    .sortedWith(compareBy(Utf16CodeUnitOrder) { it.first })

                out.append('{')
                normalised.forEachIndexed { index, (key, item) ->
                    if (index > 0) out.append(',')
                    writeString(key, out)
                    out.append(':')
                    write(item, out)
                }
                out.append('}')
            }
        }
    }

    private fun writeString(raw: String, out: StringBuilder) {
        out.append('"')
        for (ch in normalizeNfc(raw)) {
            when {
                ch == '"' -> out.append("\\\"")
                ch == '\\' -> out.append("\\\\")
                ch == '\b' -> out.append("\\b")
                ch == '\u000C' -> out.append("\\f")
                ch == '\n' -> out.append("\\n")
                ch == '\r' -> out.append("\\r")
                ch == '\t' -> out.append("\\t")
                // Only C0 controls are escaped, in lowercase hex. DEL (U+007F)
                // and U+0080 travel literally — the `weird` vector pins both,
                // and `/` is deliberately not escaped.
                ch < ' ' -> out.append("\\u").append(ch.code.toString(16).padStart(4, '0'))
                else -> out.append(ch)
            }
        }
        out.append('"')
    }
}

/**
 * JCS sorts object keys by **UTF-16 code unit** — not by code point, and not by
 * locale. The difference is observable rather than theoretical: `😂` (U+1F602)
 * sorts *before* `דּ` (U+FB33), because the high surrogate 0xD83D is less than
 * 0xFB33, while by code point it would sort after.
 *
 * Kotlin/JVM's `String.compareTo` already compares UTF-16 code units, so on
 * this target the comparator is redundant. It is written out anyway, because
 * that is a platform guarantee rather than a language one, and this is the one
 * ordering rule the entire format rests on.
 */
internal object Utf16CodeUnitOrder : Comparator<String> {
    override fun compare(a: String, b: String): Int {
        val shared = minOf(a.length, b.length)
        for (i in 0 until shared) {
            val diff = a[i].code - b[i].code
            if (diff != 0) return diff
        }
        return a.length - b.length
    }
}
