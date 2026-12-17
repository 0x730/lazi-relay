package ro.asistentlocatar.signing

/** Bounded strict UTF-8 JSON reader for flat, string-valued signed record profiles. */
public object SignedStringRecord {
    public const val MAX_BYTES: Int = 16 * 1024

    public fun decodeOrNull(bytes: ByteArray): Map<String, String>? {
        if (bytes.size > MAX_BYTES) return null
        val text = try {
            bytes.decodeToString(throwOnInvalidSequence = true)
        } catch (_: CharacterCodingException) {
            return null
        }
        return FlatJson.parseStringMapOrNull(text)
    }
}
