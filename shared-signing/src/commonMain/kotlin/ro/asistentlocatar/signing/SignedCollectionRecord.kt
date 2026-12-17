package ro.asistentlocatar.signing

/** Bounded strict UTF-8 reader for flat signed records containing strings and string arrays. */
public object SignedCollectionRecord {
    public const val MAX_BYTES: Int = 16 * 1024

    public fun decodeOrNull(bytes: ByteArray): SignedValue.Obj? {
        if (bytes.isEmpty() || bytes.size > MAX_BYTES) return null
        val snapshot = bytes.copyOf()
        val text = try {
            snapshot.decodeToString(throwOnInvalidSequence = true)
        } catch (_: CharacterCodingException) {
            return null
        }
        return FlatJson.parseCollectionRecordOrNull(text)
    }
}
