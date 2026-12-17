package ro.asistentlocatar.signing

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * §9: four outcomes, separately observable.
 *
 * Collapsing *no signature* into *invalid* would make every reading that exists
 * today look forged. Collapsing *changed key* into *invalid* would hide the one
 * event the pinning exists to surface. So each is tested on its own.
 */
class VerificationStatesTest {

    private val household = HouseholdKey.fromSeed(ByteArray(32) { 7 })
    private val other = HouseholdKey.fromSeed(ByteArray(32) { 9 })

    private val household2 = HouseholdId.parseOrNull("9BYzAer6QtbStWaJLKusZT")!!

    private val reading = ReadingPayload(
        householdId = household2,
        displayName = "Casa 7 ap 3",
        month = "2026-05",
        index = "776",
    ).toSignedValue()

    @Test
    fun `valid`() {
        val outcome = SigningEnvelope.verify(household.sign(reading), reading)
        assertEquals(Verification.Valid(household.did), outcome)
    }

    @Test
    fun `absence of a signature is normal, not a failure`() {
        assertEquals(Verification.NoSignature, SigningEnvelope.verify(null, reading))
        assertEquals(Verification.NoSignature, SigningEnvelope.verify("", reading))
        assertEquals(Verification.NoSignature, SigningEnvelope.verify("   ", reading))
    }

    @Test
    fun `a signature over a different payload does not verify`() {
        val tampered = ReadingPayload(
            householdId = household2,
            displayName = "Casa 7 ap 3",
            month = "2026-05",
            index = "1776", // the number the dispute would be about
        ).toSignedValue()
        assertIs<Verification.InvalidSignature>(
            SigningEnvelope.verify(household.sign(reading), tampered),
        )
    }

    @Test
    fun `a changed key for a pinned peer is its own state, not a generic failure`() {
        val outcome = SigningEnvelope.verify(
            detachedJws = other.sign(reading),
            payload = reading,
            pinnedDid = household.did,
        )
        assertEquals(
            Verification.PinnedKeyChanged(pinned = household.did, presented = other.did),
            outcome,
        )
    }

    @Test
    fun `a first sighting is quiet - TOFU records rather than asks`() {
        // Asking a resident to confirm a fingerprint they have no way to check
        // only teaches them to tap "yes".
        assertEquals(
            Verification.Valid(household.did),
            SigningEnvelope.verify(household.sign(reading), reading, pinnedDid = null),
        )
    }

    @Test
    fun `malformed envelopes are invalid, not crashes`() {
        val malformed = listOf(
            "not-a-jws",
            "only.two",
            "a.b.c",
            "${household.sign(reading)}extra",
            household.sign(reading).replace("..", ".x."),
        )
        for (candidate in malformed) {
            assertIs<Verification.InvalidSignature>(
                SigningEnvelope.verify(candidate, reading),
                "should be invalid: $candidate",
            )
        }
    }

    @Test
    fun `the private seed never appears in the key's own string form`() {
        val seedHex = ByteArray(32) { 7 }.joinToString("") { "%02x".format(it) }
        assertFalse(household.toString().contains(seedHex), "seed must not be in toString")
        assertTrue(household.toString().contains(household.did))
    }

    @Test
    fun `a did key round-trips through its encoding`() {
        assertEquals(household.publicKey.toList(), DidKey.decodeOrNull(household.did)?.toList())
        assertEquals(null, DidKey.decodeOrNull("did:key:zNotBase58!!"))
        assertEquals(null, DidKey.decodeOrNull("did:web:example.com"))
    }
}
