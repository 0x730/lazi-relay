package ro.asistentlocatar.signing

/**
 * The household's signing key.
 *
 * The private half is a raw 32-byte RFC 8032 seed. It never appears in a log,
 * a plaintext export, a share intent or a rendered message — [toString] is overridden so
 * that an accidental interpolation cannot leak it, and a test asserts that.
 *
 * This implementation uses an exportable software seed wrapped by an Android
 * Keystore AES key. Signing uses the seed in app memory; it is not hardware
 * backed. The seed also travels inside the encrypted backup (v4 and v5). That inclusion is required rather than optional: a
 * restore that generated a fresh key would silently change the household's
 * identity and break every pin anyone else holds.
 */
public class HouseholdKey private constructor(
    private val seed: ByteArray,
    public val publicKey: ByteArray,
) {
    public val did: String by lazy { DidKey.encode(publicKey) }

    /** The sixteen digits a resident can read down a phone line. */
    public val fingerprint: String by lazy { Fingerprint.of(did) }

    /**
     * Only for writing into the encrypted backup, as `encrypted-backup-v4`'s
     * `signingIdentity.privateKeySeed`. Never for display, logging or sharing.
     *
     * The backup carries this precisely because it cannot be re-typed the way
     * an e-mail password can: a restore that generated a fresh key would make
     * the household someone else, breaking every pin a neighbour holds.
     */
    public fun exportSeedForEncryptedBackup(): String = Base64Url.encode(seed)

    /** The detached JWS for [payload], per §6. */
    public fun sign(payload: SignedValue): String {
        val header = Base64Url.encode(protectedHeaderBytes(did))
        val body = Base64Url.encode(Jcs.canonicalize(payload))
        val signature = ed25519Sign(seed, "$header.$body".encodeToByteArray())
        return "$header..${Base64Url.encode(signature)}"
    }

    /**
     * The raw Ed25519 signature over an RFC 9421 signature base (`relay-device-write-v1`).
     *
     * Only for a relay writer key, which is generated for one building and relay and
     * never signs a residential record. A household or community identity key keeps
     * signing through [sign], whose JWS header separates it from this profile.
     */
    public fun signHttpMessage(signatureBase: ByteArray): ByteArray = ed25519Sign(seed, signatureBase)

    override fun toString(): String = "HouseholdKey($did)"

    public companion object {
        public const val SEED_BYTES: Int = 32

        public fun generate(): HouseholdKey = fromSeed(randomBytes(SEED_BYTES))

        /** Rehydrate from `encrypted-backup-v4`. Null if the field is corrupt. */
        public fun fromEncryptedBackupSeedOrNull(encoded: String): HouseholdKey? {
            val seed = Base64Url.decodeOrNull(encoded) ?: return null
            return if (seed.size == SEED_BYTES) fromSeed(seed) else null
        }

        public fun fromSeed(seed: ByteArray): HouseholdKey {
            require(seed.size == SEED_BYTES) {
                "An Ed25519 seed is $SEED_BYTES bytes, got ${seed.size}"
            }
            return HouseholdKey(seed.copyOf(), ed25519PublicKey(seed))
        }
    }
}

/**
 * The four outcomes of §9 — and they are four, not two.
 *
 * Collapsing [NoSignature] into [InvalidSignature] would make every reading
 * that exists today look forged. Collapsing [PinnedKeyChanged] into
 * [InvalidSignature] would hide the single event the pinning exists to surface.
 */
public sealed interface Verification {

    /** Signature verifies, and matches the pinned key when there is one. */
    public data class Valid(val did: String) : Verification

    /**
     * There is no signature at all. **Normal, not a failure** — today every
     * reading is unsigned, and a month must keep working with signing absent.
     */
    public data object NoSignature : Verification

    /** A signature is present and does not verify. Loud. */
    public data class InvalidSignature(val reason: String) : Verification

    /**
     * The signature verifies, but against a different key than the one pinned
     * for this peer. Loudest, and distinct from [InvalidSignature] — this is
     * the state that actually means something.
     */
    public data class PinnedKeyChanged(val pinned: String, val presented: String) : Verification
}

/** §6: `{"alg":"EdDSA","kid":"<did>"}`, JCS-canonical so its bytes are determined. */
internal fun protectedHeaderBytes(did: String): ByteArray =
    Jcs.canonicalize(signedObject("alg" to "EdDSA", "kid" to did))

public object SigningEnvelope {

    public const val SIGNATURE_BYTES: Int = 64

    /** Strict authority profile. No unsigned fallback or protected-header extensions. */
    public fun verifyRequired(detachedJws: String?, payload: SignedValue, expectedDid: String): Verification {
        if (detachedJws.isNullOrEmpty() || detachedJws.length > 512 || detachedJws.any { it.code > 127 }) {
            return Verification.InvalidSignature("required signature is absent or out of bounds")
        }
        val parts = detachedJws.split(".")
        if (parts.size != 3 || parts[1].isNotEmpty()) return Verification.InvalidSignature("invalid detached JWS")
        val headerBytes = Base64Url.decodeOrNull(parts[0])
            ?: return Verification.InvalidSignature("invalid header encoding")
        val signatureBytes = Base64Url.decodeOrNull(parts[2])
            ?: return Verification.InvalidSignature("invalid signature encoding")
        if (Base64Url.encode(headerBytes) != parts[0] || Base64Url.encode(signatureBytes) != parts[2]) {
            return Verification.InvalidSignature("noncanonical base64url")
        }
        val header = SignedStringRecord.decodeOrNull(headerBytes)
            ?: return Verification.InvalidSignature("invalid header JSON")
        if (header.keys != setOf("alg", "kid") || header["alg"] != "EdDSA" || header["kid"] != expectedDid) {
            return Verification.InvalidSignature("unsupported header or unexpected signer")
        }
        return verify(detachedJws, payload, expectedDid)
    }

    /**
     * Verify [detachedJws] over [payload].
     *
     * [pinnedDid] is the key already recorded for this peer, or null on a first
     * sighting — TOFU records quietly, because asking a resident to confirm a
     * fingerprint they have no way to check only teaches them to tap "yes".
     */
    public fun verify(
        detachedJws: String?,
        payload: SignedValue,
        pinnedDid: String? = null,
    ): Verification {
        if (detachedJws.isNullOrBlank()) return Verification.NoSignature

        val parts = detachedJws.split(".")
        if (parts.size != 3 || parts[1].isNotEmpty()) {
            return Verification.InvalidSignature("not a detached JWS compact serialisation")
        }
        val (headerPart, _, signaturePart) = parts

        val headerJson = Base64Url.decodeOrNull(headerPart)
            ?: return Verification.InvalidSignature("protected header is not base64url")
        val header = FlatJson.parseStringMapOrNull(headerJson.decodeToString())
            ?: return Verification.InvalidSignature("protected header is not a flat JSON object")

        if (header["alg"] != "EdDSA") {
            return Verification.InvalidSignature("alg is ${header["alg"]}, expected EdDSA")
        }
        val did = header["kid"]
            ?: return Verification.InvalidSignature("protected header has no kid")
        val publicKey = DidKey.decodeOrNull(did)
            ?: return Verification.InvalidSignature("kid is not an Ed25519 did:key")

        val signature = Base64Url.decodeOrNull(signaturePart)
            ?: return Verification.InvalidSignature("signature is not base64url")
        if (signature.size != SIGNATURE_BYTES) {
            return Verification.InvalidSignature(
                "signature is ${signature.size} bytes, expected $SIGNATURE_BYTES",
            )
        }

        val body = Base64Url.encode(Jcs.canonicalize(payload))
        val signingInput = "$headerPart.$body".encodeToByteArray()
        if (!ed25519Verify(publicKey, signingInput, signature)) {
            return Verification.InvalidSignature("signature does not verify over the payload")
        }

        // Only reached when the signature is good, so a changed pin is reported
        // as a changed pin rather than as a generic failure.
        return if (pinnedDid != null && pinnedDid != did) {
            Verification.PinnedKeyChanged(pinned = pinnedDid, presented = did)
        } else {
            Verification.Valid(did)
        }
    }
}
