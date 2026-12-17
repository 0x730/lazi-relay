package ro.asistentlocatar.signing

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The identity must survive a backup and a restore unchanged.
 *
 * This is the one property in the whole module with irreversible consequences.
 * A restore that produced a *different* key would not fail loudly — it would
 * succeed, and quietly make the household someone else: every pin a neighbour
 * holds would break, and every reading signed before the restore would stop
 * tying to the household that signed it.
 */
class BackupRoundTripTest {

    @Test
    fun `a key survives export and restore with the same identity`() {
        val original = HouseholdKey.generate()

        val restored = HouseholdKey.fromEncryptedBackupSeedOrNull(
            original.exportSeedForEncryptedBackup(),
        )

        assertEquals(original.did, restored?.did, "the did:key must be identical")
        assertEquals(original.fingerprint, restored?.fingerprint)
        assertEquals(original.publicKey.toList(), restored?.publicKey?.toList())
    }

    @Test
    fun `a restored key verifies signatures made before the restore`() {
        val original = HouseholdKey.generate()
        val payload = ReadingPayload(
            householdId = HouseholdId.generate(),
            displayName = "Casa 7 ap 3",
            month = "2026-05",
            index = "776",
        ).toSignedValue()
        val signedBeforeBackup = original.sign(payload)

        val restored = HouseholdKey.fromEncryptedBackupSeedOrNull(
            original.exportSeedForEncryptedBackup(),
        )!!

        // Same key, so the old signature still verifies and the pin still holds.
        assertEquals(
            Verification.Valid(original.did),
            SigningEnvelope.verify(signedBeforeBackup, payload, pinnedDid = restored.did),
        )
        // And it produces byte-identical signatures going forward.
        assertEquals(signedBeforeBackup, restored.sign(payload))
    }

    @Test
    fun `a regenerated key is a different household, which is what must never happen`() {
        val lost = HouseholdKey.generate()
        val regenerated = HouseholdKey.generate()
        assertTrue(lost.did != regenerated.did)

        val payload = ReadingPayload(
            householdId = HouseholdId.generate(),
            displayName = "Casa 7 ap 3",
            month = "2026-05",
            index = "776",
        ).toSignedValue()

        // A neighbour pinned the old key. The new one surfaces as the loudest
        // state there is -- which is exactly why the seed travels in the backup.
        val outcome = SigningEnvelope.verify(
            regenerated.sign(payload),
            payload,
            pinnedDid = lost.did,
        )
        assertTrue(outcome is Verification.PinnedKeyChanged)
    }

    @Test
    fun `the exported seed is the published RFC 8032 seed, base64url and unpadded`() {
        // Cross-checks the encoding the backup contract writes down, against the
        // one value in this repo whose bytes come from a published source.
        val seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
            .chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val encoded = HouseholdKey.fromSeed(seed).exportSeedForEncryptedBackup()

        assertEquals("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A", encoded)
        assertTrue(!encoded.contains('='), "base64url in this format is unpadded")
        assertTrue(!encoded.contains('+') && !encoded.contains('/'), "url alphabet")
    }

    @Test
    fun `a corrupt seed is refused rather than silently becoming a new identity`() {
        assertNull(HouseholdKey.fromEncryptedBackupSeedOrNull("not base64url !!"))
        assertNull(HouseholdKey.fromEncryptedBackupSeedOrNull(""))
        // Right alphabet, wrong length: 31 bytes, not 32.
        assertNull(HouseholdKey.fromEncryptedBackupSeedOrNull("A".repeat(42)))
    }
}
