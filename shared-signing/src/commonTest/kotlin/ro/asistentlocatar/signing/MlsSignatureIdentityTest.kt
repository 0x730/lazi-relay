package ro.asistentlocatar.signing

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The two properties this derivation exists for.
 *
 * **A restore is still the same member**: the same seed and the same complex
 * give back the same key, so a resident who replaces a phone is not a stranger
 * the administrator has to admit again. And **it is not the `did:key`**, so no
 * single Ed25519 key signs both MLS structures and this repository's envelope.
 */
class MlsSignatureIdentityTest {

    private val seed = ByteArray(HouseholdKey.SEED_BYTES) { (it + 1).toByte() }
    private val complex = "9BYzAer6QtbStWaJLKusZT"

    @Test
    fun `the same seed and complex derive the same key every time`() {
        val first = MlsSignatureIdentity.derive(seed, complex)
        val second = MlsSignatureIdentity.derive(seed.copyOf(), complex)

        assertContentEquals(first.publicKey, second.publicKey)
        assertContentEquals(first.exportSeedForEngine(), second.exportSeedForEngine())
    }

    @Test
    fun `it is not the household signing key`() {
        val mls = MlsSignatureIdentity.derive(seed, complex)
        val household = ComplexIdentity.derive(seed, complex)

        assertFalse(
            mls.publicKey.contentEquals(household.key.publicKey),
            "the MLS key must not be the key that signs envelopes",
        )
        assertFalse(
            mls.exportSeedForEngine().contentEquals(seed),
            "nor the household root seed itself",
        )
    }

    @Test
    fun `a household in two complexes is two unrelated MLS identities`() {
        val here = MlsSignatureIdentity.derive(seed, complex)
        val there = MlsSignatureIdentity.derive(seed, "another-complex")

        assertFalse(here.publicKey.contentEquals(there.publicKey))
    }

    @Test
    fun `the private half is a 32-byte seed, which is what the engine stores`() {
        val key = MlsSignatureIdentity.derive(seed, complex)

        assertEquals(HouseholdKey.SEED_BYTES, key.exportSeedForEngine().size)
        assertEquals(32, key.publicKey.size)
    }

    @Test
    fun `the exported seed is a copy, so a caller cannot reach in and change ours`() {
        val key = MlsSignatureIdentity.derive(seed, complex)
        val taken = key.exportSeedForEngine()
        taken.fill(0)

        assertFalse(
            key.exportSeedForEngine().all { it == 0.toByte() },
            "clearing the caller's copy must not clear ours",
        )
    }

    @Test
    fun `the public half matches the seed under the same derivation the envelope uses`() {
        val key = MlsSignatureIdentity.derive(seed, complex)

        // An independent route to the same answer: rebuild a household key from
        // the exported seed and compare its public half.
        assertContentEquals(
            HouseholdKey.fromSeed(key.exportSeedForEngine()).publicKey,
            key.publicKey,
        )
    }

    @Test
    fun `an encoded seed takes the same route, and a bad one yields nothing`() {
        val encoded = HouseholdKey.fromSeed(seed).exportSeedForEncryptedBackup()

        assertContentEquals(
            MlsSignatureIdentity.derive(seed, complex).publicKey,
            requireNotNull(MlsSignatureIdentity.deriveFromEncodedSeed(encoded, complex)).publicKey,
        )
        assertNull(MlsSignatureIdentity.deriveFromEncodedSeed("not-a-seed", complex))
        assertNull(MlsSignatureIdentity.deriveFromEncodedSeed(Base64Url.encode(ByteArray(31)), complex))
    }

    @Test
    fun `a malformed seed or an absent complex is refused rather than guessed`() {
        assertFailsWith<IllegalArgumentException> { MlsSignatureIdentity.derive(ByteArray(31), complex) }
        assertFailsWith<IllegalArgumentException> { MlsSignatureIdentity.derive(seed, "") }
    }

    @Test
    fun `a rendered key carries nothing`() {
        val rendered = MlsSignatureIdentity.derive(seed, complex).toString()

        assertTrue(rendered.contains("redacted"))
        assertNotEquals("", rendered)
        assertFalse(rendered.contains(complex), "not even which complex it belongs to")
    }
}
