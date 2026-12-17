package ro.asistentlocatar.signing

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class BackupIdentityValidationTest {
    @Test
    fun newBackupIdentityRequiresExactlySixteenBytesWithoutChangingLegacyParsing() {
        val generated = HouseholdId.generate()
        assertEquals(generated, HouseholdId.parseFixedLengthOrNull(generated.value))
        assertNotNull(HouseholdId.parseOrNull("2"))
        assertNull(HouseholdId.parseFixedLengthOrNull("2"))
        assertNull(HouseholdId.parseFixedLengthOrNull("1".repeat(17)))
        assertNotNull(HouseholdId.parseFixedLengthOrNull("1".repeat(16)))
        assertNull(HouseholdId.parseFixedLengthOrNull("invalid-identity"))
    }
}
