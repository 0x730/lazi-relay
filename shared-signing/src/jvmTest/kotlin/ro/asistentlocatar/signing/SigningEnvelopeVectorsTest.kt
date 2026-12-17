package ro.asistentlocatar.signing

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Every case in the committed vectors, checked end to end.
 *
 * These are the tests that make the claim in the contract true: that a second
 * implementation in another language can be checked against this one without
 * running this one.
 */
class SigningEnvelopeVectorsTest {

    private val vectors = Vectors.json("vectors.json").jsonObject
    private val seed = vectors["privateKeySeedHex"]!!.jsonPrimitive.content.hexToBytes()
    private val key = HouseholdKey.fromSeed(seed)
    private val cases = vectors["cases"]!!.jsonArray.map { it.jsonObject }

    @Test
    fun `the published RFC 8032 keypair produces the recorded did key`() {
        assertEquals(
            vectors["publicKeyHex"]!!.jsonPrimitive.content,
            key.publicKey.toHex(),
            "public key derived from the RFC 8032 seed",
        )
        assertEquals(vectors["did"]!!.jsonPrimitive.content, key.did)
        assertTrue(key.did.startsWith("did:key:z6Mk"), "every Ed25519 did:key begins z6Mk")
    }

    @Test
    fun `the spoken fingerprint matches, and is sixteen digits in four groups`() {
        assertEquals(vectors["fingerprint"]!!.jsonPrimitive.content, key.fingerprint)
        assertTrue(
            Regex("""\d{4} \d{4} \d{4} \d{4}""").matches(key.fingerprint),
            "fingerprint should read like a bank card number, was ${key.fingerprint}",
        )
    }

    @Test
    fun `canonical bytes match the vector, byte for byte`() {
        for (case in cases) {
            val payload = payloadOf(case)
            val canonical = Jcs.canonicalize(payload).decodeToString()
            assertEquals(
                case["canonicalBytes"]!!.jsonPrimitive.content,
                canonical,
                "canonical bytes for ${name(case)}",
            )
            assertEquals(
                case["canonicalBytesHex"]!!.jsonPrimitive.content,
                Jcs.canonicalize(payload).toHex(),
                "canonical bytes (hex) for ${name(case)}",
            )
        }
    }

    @Test
    fun `signing reproduces the recorded detached JWS exactly`() {
        for (case in cases) {
            assertEquals(
                case["detachedJws"]!!.jsonPrimitive.content,
                key.sign(payloadOf(case)),
                "detached JWS for ${name(case)} — Ed25519 is deterministic and " +
                    "the payload carries no timestamp, so this must be exact",
            )
        }
    }

    @Test
    fun `the raw signature is 64 bytes with no framing of any kind`() {
        for (case in cases) {
            val signature = key.sign(payloadOf(case)).substringAfterLast("..")
            val bytes = assertNotNull(Base64Url.decodeOrNull(signature))
            assertEquals(
                SigningEnvelope.SIGNATURE_BYTES,
                bytes.size,
                "a signature carrying a library's own prefix is not an RFC 8032 " +
                    "signature and nothing outside that library can verify it",
            )
            assertEquals(case["signatureHex"]!!.jsonPrimitive.content, bytes.toHex())
        }
    }

    @Test
    fun `every vector verifies against its own payload`() {
        for (case in cases) {
            val payload = payloadOf(case)
            val outcome = SigningEnvelope.verify(
                case["detachedJws"]!!.jsonPrimitive.content,
                payload,
            )
            assertEquals(Verification.Valid(key.did), outcome, "verifying ${name(case)}")
        }
    }

    @Test
    fun `a decomposed identifier signs identically to the precomposed one`() {
        // The payoff of the NFC rule in §3, and the reason it exists: the same
        // Romanian name typed two ways must not look like two different people.
        val precomposed = cases.single { name(it) == "reading-diacritics" }
        val decomposed = cases.single { name(it) == "reading-decomposed-nfc" }

        assertEquals(
            key.sign(payloadOf(precomposed)),
            key.sign(payloadOf(decomposed)),
            "decomposed and precomposed spellings must produce one signature",
        )
    }

    @Test
    fun `the typed reading payload reproduces the vector's canonical bytes`() {
        // The payload shape of section 8, built through the typed API rather
        // than read out of the vector file -- so the Kotlin and the contract
        // are checked against each other, not merely against the same JSON.
        val case = cases.single { name(it) == "reading-ascii" }
        val payload = ReadingPayload(
            householdId = assertNotNull(
                HouseholdId.parseOrNull(vectors["householdId"]!!.jsonPrimitive.content),
            ),
            displayName = "Casa 7 ap 3",
            month = "2026-05",
            index = "776",
        )
        assertEquals(
            case["canonicalBytes"]!!.jsonPrimitive.content,
            Jcs.canonicalize(payload.toSignedValue()).decodeToString(),
        )
        assertEquals(case["detachedJws"]!!.jsonPrimitive.content, key.sign(payload.toSignedValue()))
    }

    @Test
    fun `a household id is opaque, stable, and not the key`() {
        val generated = HouseholdId.generate()
        assertNotNull(HouseholdId.parseOrNull(generated.value))
        assertTrue(generated.value.none { it in "0OIl" }, "base58btc drops ambiguous glyphs")
        // Identity and device are different questions: two devices in one
        // household (card 0022, the caregiver case) share a hid, not a key.
        assertTrue(!generated.value.startsWith("did:"), "a household id is not a did:key")
        assertEquals(null, HouseholdId.parseOrNull(""))
        assertEquals(null, HouseholdId.parseOrNull("not base58 !!"))
    }

    private fun name(case: JsonObject): String = case["name"]!!.jsonPrimitive.content

    private fun payloadOf(case: JsonObject): SignedValue =
        assertNotNull(
            case["payload"]!!.toSignedValueOrNull(),
            "a vector payload must contain no JSON numbers",
        )
}
