package ro.asistentlocatar.signing

/**
 * base64url without padding, per RFC 7515 §2.
 *
 * Hand-written rather than taken from `kotlin.io.encoding`, whose API is still
 * opt-in and whose padding behaviour has moved between Kotlin versions. This is
 * twenty lines, it is pinned by the committed vectors, and it cannot drift.
 */
public object Base64Url {

    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    public fun encode(bytes: ByteArray): String {
        val out = StringBuilder((bytes.size * 4 + 2) / 3)
        var i = 0
        while (i + 2 < bytes.size) {
            val chunk = (bytes[i].toInt() and 0xFF shl 16) or
                (bytes[i + 1].toInt() and 0xFF shl 8) or
                (bytes[i + 2].toInt() and 0xFF)
            out.append(ALPHABET[chunk ushr 18 and 0x3F])
            out.append(ALPHABET[chunk ushr 12 and 0x3F])
            out.append(ALPHABET[chunk ushr 6 and 0x3F])
            out.append(ALPHABET[chunk and 0x3F])
            i += 3
        }
        when (bytes.size - i) {
            1 -> {
                val chunk = bytes[i].toInt() and 0xFF shl 16
                out.append(ALPHABET[chunk ushr 18 and 0x3F])
                out.append(ALPHABET[chunk ushr 12 and 0x3F])
            }
            2 -> {
                val chunk = (bytes[i].toInt() and 0xFF shl 16) or (bytes[i + 1].toInt() and 0xFF shl 8)
                out.append(ALPHABET[chunk ushr 18 and 0x3F])
                out.append(ALPHABET[chunk ushr 12 and 0x3F])
                out.append(ALPHABET[chunk ushr 6 and 0x3F])
            }
        }
        return out.toString()
    }

    /** Returns null for anything that is not unpadded base64url. */
    public fun decodeOrNull(text: String): ByteArray? {
        if (text.any { it == '=' }) return null
        val bits = ArrayList<Byte>(text.length * 3 / 4)
        var buffer = 0
        var held = 0
        for (ch in text) {
            val value = ALPHABET.indexOf(ch)
            if (value < 0) return null
            buffer = (buffer shl 6) or value
            held += 6
            if (held >= 8) {
                held -= 8
                bits.add((buffer ushr held and 0xFF).toByte())
            }
        }
        // Leftover bits must be zero, or the encoding was not canonical.
        if (held > 0 && (buffer and ((1 shl held) - 1)) != 0) return null
        return bits.toByteArray()
    }
}
