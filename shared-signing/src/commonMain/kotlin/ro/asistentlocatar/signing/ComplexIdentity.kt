package ro.asistentlocatar.signing

/**
 * Who a household is **inside one complex**.
 *
 * A software seed, encrypted by a platform wrapping key, derives per-context
 * household IDs and signing keys using HKDF with the exact complex ID as salt:
 *
 * hid_c = base58btc(HKDF(seed, complexId, "lazi-hid-v1", 16))
 * key_c = Ed25519(HKDF(seed, complexId, "lazi-sig-v1", 32))
 *
 * These identifiers separate cryptographic contexts. Names, traffic, timing and
 * other metadata may still link a resident across complexes. Recovery needs the
 * seed AND exact context identifiers plus membership/trust state; seed-only
 * restoration cannot reconstruct unknown contexts. A derived key alone does
 * not reveal the root seed or the other context keys.
 */
public data class ComplexIdentity(
    val householdId: HouseholdId,
    val key: HouseholdKey,
) {
    public companion object {
        public const val HOUSEHOLD_ID_INFO: String = "lazi-hid-v1"
        public const val SIGNING_KEY_INFO: String = "lazi-sig-v1"

        /** Bytes of a household id: the same 16 the standalone form always used. */
        public const val HOUSEHOLD_ID_BYTES: Int = HouseholdId.RANDOM_BYTES

        /**
         * Derive this household's identity in [complexId].
         *
         * [seed] is the household's 32-byte Ed25519 seed — the same one
         * `encrypted-backup-v4` carries. [complexId] is the salt, so the same
         * seed in two complexes produces distinct cryptographic identities.
         */
        /**
         * Derive from the seed as `encrypted-backup-v4` stores it.
         *
         * The base64url form is what every caller actually holds, and the
         * decoder is internal to this module on purpose — the seed's encoding
         * is the format's business, not the app's. Null when the string is not
         * a 32-byte seed.
         */
        public fun deriveFromEncodedSeed(
            encodedSeed: String,
            complexId: String,
        ): ComplexIdentity? {
            val seed = Base64Url.decodeOrNull(encodedSeed) ?: return null
            if (seed.size != HouseholdKey.SEED_BYTES) return null
            return derive(seed, complexId)
        }

        public fun derive(seed: ByteArray, complexId: String): ComplexIdentity {
            require(seed.size == HouseholdKey.SEED_BYTES) {
                "a household seed is ${HouseholdKey.SEED_BYTES} bytes, got ${seed.size}"
            }
            val salt = complexId.encodeToByteArray()
            return ComplexIdentity(
                householdId = HouseholdId.fromBytes(
                    Hkdf.derive(
                        seed = seed,
                        salt = salt,
                        info = HOUSEHOLD_ID_INFO.encodeToByteArray(),
                        length = HOUSEHOLD_ID_BYTES,
                    ),
                ),
                key = HouseholdKey.fromSeed(
                    Hkdf.derive(
                        seed = seed,
                        salt = salt,
                        info = SIGNING_KEY_INFO.encodeToByteArray(),
                        length = HouseholdKey.SEED_BYTES,
                    ),
                ),
            )
        }
    }
}
