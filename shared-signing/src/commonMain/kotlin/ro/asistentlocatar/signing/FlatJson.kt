package ro.asistentlocatar.signing

/**
 * Shared strict grammar for flat signed records. Protected headers and the
 * string-only record entrypoint accept string values only; collection records
 * explicitly opt into arrays of strings. Neither profile accepts nested values,
 * non-string scalars, duplicate names or trailing input.
 */
internal object FlatJson {

    fun parseStringMapOrNull(text: String): Map<String, String>? =
        parseMapOrNull(text, allowArrays = false)?.mapValues { (_, value) ->
            // The array-disabled grammar produces only Text values.
            (value as SignedValue.Text).value
        }

    fun parseCollectionRecordOrNull(text: String): SignedValue.Obj? =
        parseMapOrNull(text, allowArrays = true)?.let { SignedValue.Obj(it) }

    @Suppress("ReturnCount")
    private fun parseMapOrNull(text: String, allowArrays: Boolean): Map<String, SignedValue>? {
        val out = LinkedHashMap<String, SignedValue>()
        var i = 0

        fun skipSpace() {
            while (i < text.length && text[i] in " \t\n\r") i++
        }

        fun readString(): String? {
            if (i >= text.length || text[i] != '"') return null
            i++
            val sb = StringBuilder()
            while (i < text.length) {
                when (val ch = text[i]) {
                    '"' -> {
                        i++
                        val value = sb.toString()
                        var j = 0
                        while (j < value.length) {
                            val code = value[j].code
                            if (code in 0xD800..0xDBFF) {
                                if (j + 1 >= value.length || value[j + 1].code !in 0xDC00..0xDFFF) return null
                                j += 2
                            } else {
                                if (code in 0xDC00..0xDFFF) return null
                                j++
                            }
                        }
                        return value
                    }
                    '\\' -> {
                        i++
                        if (i >= text.length) return null
                        when (val esc = text[i]) {
                            '"', '\\', '/' -> sb.append(esc)
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (i + 4 >= text.length) return null
                                val digits = text.substring(i + 1, i + 5)
                                if (!digits.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
                                val code = digits.toInt(16)
                                sb.append(code.toChar())
                                i += 4
                            }
                            else -> return null
                        }
                        i++
                    }
                    else -> {
                        if (ch < ' ') return null
                        sb.append(ch)
                        i++
                    }
                }
            }
            return null
        }

        fun readStringArray(): SignedValue.Arr? {
            if (i >= text.length || text[i] != '[') return null
            i++
            skipSpace()
            val items = ArrayList<SignedValue>()
            if (i < text.length && text[i] == ']') {
                i++
                return SignedValue.Arr(items)
            }
            while (i < text.length) {
                skipSpace()
                items.add(SignedValue.Text(readString() ?: return null))
                skipSpace()
                if (i >= text.length) return null
                when (text[i]) {
                    ',' -> i++
                    ']' -> {
                        i++
                        return SignedValue.Arr(items)
                    }
                    else -> return null
                }
            }
            return null
        }

        skipSpace()
        if (i >= text.length || text[i] != '{') return null
        i++
        skipSpace()
        if (i < text.length && text[i] == '}') {
            i++
            skipSpace()
            return if (i == text.length) out else null
        }

        while (i < text.length) {
            skipSpace()
            val key = readString() ?: return null
            skipSpace()
            if (i >= text.length || text[i] != ':') return null
            i++
            skipSpace()
            val value = if (allowArrays && i < text.length && text[i] == '[') {
                readStringArray() ?: return null
            } else {
                SignedValue.Text(readString() ?: return null)
            }
            if (key in out) return null
            out[key] = value
            skipSpace()
            if (i >= text.length) return null
            when (text[i]) {
                ',' -> i++
                '}' -> {
                    i++
                    skipSpace()
                    return if (i == text.length) out else null
                }
                else -> return null
            }
        }
        return null
    }
}
