package ro.asistentlocatar.signing

/** SHA-256 of canonical payload bytes; a content reference, not a signature. */
public object CanonicalDigest {
    public fun sha256Hex(value: SignedValue): String = sha256Hex(Jcs.canonicalize(value))

    /** SHA-256 of exact bytes, without text decoding or canonicalization. */
    public fun sha256Hex(bytes: ByteArray): String = sha256(bytes)
        .joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
}
