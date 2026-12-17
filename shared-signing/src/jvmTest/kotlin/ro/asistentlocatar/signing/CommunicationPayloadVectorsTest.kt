package ro.asistentlocatar.signing

import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * §6 of `communication-artifacts-v1.md`, built through the typed API.
 *
 * `SigningEnvelopeVectorsTest` already reads every case out of the vector file
 * and checks the canonicalisation. This test does the opposite: it constructs
 * each payload the way the app constructs it and asserts the same bytes come
 * out — so the Kotlin and the contract are checked against **each other**, not
 * merely against the same JSON.
 */
class CommunicationPayloadVectorsTest {

    private val vectors = Vectors.json("vectors.json").jsonObject
    private val key = Vectors.key()
    private val hid = assertNotNull(
        HouseholdId.parseOrNull(vectors["householdId"]!!.jsonPrimitive.content),
    )

    private fun case(name: String) = vectors["cases"]!!.jsonArray
        .map { it.jsonObject }
        .single { it["name"]!!.jsonPrimitive.content == name }

    private fun assertMatches(name: String, payload: SignedValue) {
        val case = case(name)
        assertEquals(
            case["canonicalBytes"]!!.jsonPrimitive.content,
            Jcs.canonicalize(payload).decodeToString(),
            "canonical bytes for $name",
        )
        assertEquals(
            case["detachedJws"]!!.jsonPrimitive.content,
            key.sign(payload),
            "detached JWS for $name",
        )
    }

    private fun instant(value: String) = assertNotNull(CanonicalInstant.parseOrNull(value))

    private fun date(value: String) = assertNotNull(CanonicalDate.parseOrNull(value))

    @Test
    fun `the ballot payload reproduces its vector`() {
        assertMatches(
            "ballot",
            BallotPayload(
                pollId = "sondaj-2026-09-parcare",
                householdId = hid,
                displayName = "Casa 7 ap 3",
                option = 2,
                castAt = instant("2026-09-18T19:04:00Z"),
            ).toSignedValue(),
        )
    }

    @Test
    fun `the poll payload reproduces its vector, and omits a deadline it does not have`() {
        val options = listOf("Da", "Nu", "Mă abțin")
        assertMatches(
            "poll",
            PollPayload(
                id = "sondaj-2026-09-parcare",
                householdId = hid,
                displayName = "Casa 7 ap 3",
                question = "Montăm bariera la intrare?",
                options = options,
                deadline = instant("2026-09-20T20:00:00Z"),
                eligibility = "oricine-din-grup",
            ).toSignedValue(),
        )
        assertMatches(
            "poll-no-deadline",
            PollPayload(
                id = "sondaj-2026-09-parcare",
                householdId = hid,
                displayName = "Casa 7 ap 3",
                question = "Montăm bariera la intrare?",
                options = options,
                deadline = null,
                eligibility = "oricine-din-grup",
            ).toSignedValue(),
        )
    }

    @Test
    fun `the announcement payload reproduces its vector`() {
        assertMatches(
            "announcement",
            AnnouncementPayload(
                id = "anunt-2026-09-a",
                householdId = hid,
                displayName = "Administrație",
                title = "Oprire apă joi",
                text = "Joi 12.09 între 09:00 și 14:00 se oprește apa pe toată strada.",
                deadline = date("2026-09-12"),
                document = "factura-2026-08.pdf",
            ).toSignedValue(),
        )
    }

    @Test
    fun `the result payload reproduces its vector`() {
        assertMatches(
            "result",
            ResultPayload(
                pollId = "sondaj-2026-09-parcare",
                householdId = hid,
                displayName = "Casa 7 ap 3",
                rule = "ultimul-vot-per-gospodarie-v1",
                counts = mapOf(1 to 12, 2 to 5, 3 to 2),
                eligible = 34,
                counted = 19,
                late = 2,
                invalid = 1,
            ).toSignedValue(),
        )
    }

    @Test
    fun `ten options sort as strings, so option ten comes before option two`() {
        // The one place an implementation reaching for numeric order would
        // disagree with every other implementation, and it would disagree
        // silently: the signature would simply fail to verify.
        assertMatches(
            "result-ten-options",
            ResultPayload(
                pollId = "sondaj-2026-09-culoare",
                householdId = hid,
                displayName = "Casa 7 ap 3",
                rule = "ultimul-vot-per-gospodarie-v1",
                counts = (1..10).associateWith { it },
            ).toSignedValue(),
        )
    }

    @Test
    fun `an instant that is not UTC to the second is not a canonical instant`() {
        // The payload can only carry the one form, so the conversion cannot be
        // skipped by accident: a caller handing over what the message rendered
        // gets null rather than a signature nobody else can reproduce.
        assertNull(CanonicalInstant.parseOrNull("2026-09-18T22:04:00+03:00"))
        assertNull(CanonicalInstant.parseOrNull("2026-09-18T19:04:00.500Z"))
        assertNull(CanonicalInstant.parseOrNull("2026-09-18T19:04Z"))
        assertNull(CanonicalInstant.parseOrNull("2026-09-18"))
        assertNull(CanonicalDate.parseOrNull("2026-09-18T19:04:00Z"))
        assertNull(CanonicalDate.parseOrNull("18.09.2026"))
    }

    @Test
    fun `a display name signs the same however it was spaced`() {
        // The same rule ReadingPayload applies, for the same reason: a name
        // re-typed with a double space is the same household.
        val spaced = BallotPayload(
            pollId = "sondaj-2026-09-parcare",
            householdId = hid,
            displayName = "  Casa 7   ap 3 ",
            option = 2,
            castAt = instant("2026-09-18T19:04:00Z"),
        )
        assertMatches("ballot", spaced.toSignedValue())
    }
}
