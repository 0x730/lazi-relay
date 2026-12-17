package ro.asistentlocatar.signing

/**
 * The key this household signs MLS with, in one complex.
 *
 * The private half is a raw 32-byte RFC 8032 seed, which is exactly what OpenMLS
 * stores for Ed25519 — so it crosses to the engine unchanged rather than through
 * a format nobody else uses.
 */
public class MlsSignatureKey internal constructor(
    private val seed: ByteArray,
    public val publicKey: ByteArray,
) {
    /**
     * Only for handing to the MLS engine. Never for display, logging, sharing or
     * a backup — a copy is returned so the caller cannot reach in and change
     * this one, and the caller should overwrite theirs when done.
     */
    public fun exportSeedForEngine(): ByteArray = seed.copyOf()

    /** Never print key material, not even truncated, not even in a crash log. */
    override fun toString(): String = "MlsSignatureKey(<redacted>)"
}

/**
 * Deriving the MLS signature key, rather than generating one.
 *
 * Two properties follow from deriving it, and both matter more than they look.
 * Nothing new has to be kept secret at rest: the household seed is already the
 * one secret this app protects, and this is a function of it. And a resident who
 * restores a backup onto a new phone **re-derives the same key**, so they are
 * still the same member of the same group rather than a stranger who has to be
 * re-admitted.
 *
 * It is deliberately **not** the household's `did:key`. Those sign different
 * structures — MLS signs `LeafNodeTBS` and friends, this repository's envelope
 * signs JCS-canonical payloads — and using one Ed25519 key for both is
 * cross-protocol key reuse. No attack on that combination is known; the
 * derivation costs nothing, and a system whose whole claim is key custody should
 * not be the place to find out.
 *
 * The complex id is the salt, exactly as in [ComplexIdentity], so a household in
 * two buildings is two unrelated MLS identities.
 */
public object MlsSignatureIdentity {

    /** Distinct from [ComplexIdentity.SIGNING_KEY_INFO]; that is the point. */
    public const val SIGNATURE_KEY_INFO: String = "lazi-mls-sig-v1"

    /**
     * @param seed the household's 32-byte Ed25519 seed, as `encrypted-backup-v4`
     * carries it.
     * @param complexId the salt, so the same seed in two complexes produces
     * unrelated MLS identities.
     */
    public fun derive(seed: ByteArray, complexId: String): MlsSignatureKey {
        require(seed.size == HouseholdKey.SEED_BYTES) {
            "A household seed is ${HouseholdKey.SEED_BYTES} bytes, got ${seed.size}"
        }
        require(complexId.isNotEmpty()) { "An MLS signature key needs a complex to belong to" }
        val derived = Hkdf.derive(
            seed = seed,
            salt = complexId.encodeToByteArray(),
            info = SIGNATURE_KEY_INFO.encodeToByteArray(),
            length = HouseholdKey.SEED_BYTES,
        )
        // Through HouseholdKey for the public half rather than reaching for the
        // platform primitive: it is the same RFC 8032 derivation, already tested
        // against published vectors, and there is no second implementation to
        // disagree with the first.
        return MlsSignatureKey(derived, HouseholdKey.fromSeed(derived).publicKey)
    }

    /** Null when the stored seed is not a seed; see [HouseholdKey.fromEncryptedBackupSeedOrNull]. */
    public fun deriveFromEncodedSeed(encodedSeed: String, complexId: String): MlsSignatureKey? {
        val seed = Base64Url.decodeOrNull(encodedSeed) ?: return null
        if (seed.size != HouseholdKey.SEED_BYTES) return null
        return derive(seed, complexId)
    }
}
