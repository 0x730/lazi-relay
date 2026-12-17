package ro.asistentlocatar.signing

/**
 * base58btc, the multibase `z` encoding used by `did:key`.
 *
 * Big-integer division by 58 written out over a byte array, so the module needs
 * no bignum type on any platform.
 */
internal object Base58 {

    private const val ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

    fun encode(input: ByteArray): String {
        if (input.isEmpty()) return ""
        val digits = IntArray(input.size * 2)
        var length = 0
        for (byte in input) {
            var carry = byte.toInt() and 0xFF
            var i = 0
            while (i < length || carry != 0) {
                if (i < length) carry += digits[i] shl 8
                digits[i] = carry % 58
                carry /= 58
                i++
            }
            length = i
        }
        val out = StringBuilder()
        // Every leading zero byte is one leading '1'.
        for (byte in input) {
            if (byte.toInt() != 0) break
            out.append(ALPHABET[0])
        }
        for (i in length - 1 downTo 0) out.append(ALPHABET[digits[i]])
        return out.toString()
    }

    fun decodeOrNull(input: String): ByteArray? {
        if (input.isEmpty()) return ByteArray(0)
        val bytes = IntArray(input.length * 2)
        var length = 0
        for (ch in input) {
            var carry = ALPHABET.indexOf(ch)
            if (carry < 0) return null
            var i = 0
            while (i < length || carry != 0) {
                if (i < length) carry += bytes[i] * 58
                bytes[i] = carry and 0xFF
                carry = carry shr 8
                i++
            }
            length = i
        }
        val leadingZeros = input.takeWhile { it == ALPHABET[0] }.length
        val out = ByteArray(leadingZeros + length)
        for (i in 0 until length) out[leadingZeros + i] = bytes[length - 1 - i].toByte()
        return out
    }
}
