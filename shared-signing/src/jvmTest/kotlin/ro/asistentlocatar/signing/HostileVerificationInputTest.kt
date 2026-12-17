package ro.asistentlocatar.signing

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.fail

/**
 * The verification boundary, driven by the frozen BC-03 corpus.
 *
 * Everything a peer sends arrives here as bytes chosen by that peer: the
 * `kid` in the protected header becomes a public key, the third segment
 * becomes a signature. Neither has been checked by anyone when it reaches
 * BouncyCastle.
 *
 * The corpus is fixed before any run and lives in the spec workspace, beside
 * the upstream vectors it is derived from, so the same inputs drive the
 * out-of-process provider comparison in
 * `experiments/release-assurance/run_bc_regression.py`. That comparison is what
 * makes this test more than a restatement of today's behaviour: 1.72 answers
 * "false" for a low-order public key, while 1.85.2 throws
 * `IllegalArgumentException` from the parameter constructor. A verifier that
 * lets the provider's choice decide whether the app returns a verdict or
 * crashes is a verifier that changes meaning on a dependency bump.
 */
class HostileVerificationInputTest {

    private val corpus: JsonObject by lazy {
        val root = generateSequence(File(".").absoluteFile) { it.parentFile }
            .first { File(it, "settings.gradle.kts").exists() }
        Json.parseToJsonElement(
            File(root, "contracts/release-assurance-v1/ed25519-malformed-corpus.json")
                .readText(),
        ).jsonObject
    }

    private val curveCases get() = corpus["cases"]!!.jsonArray.map { it.jsonObject }
    private val jwsCases get() = corpus["jwsBoundary"]!!.jsonArray.map { it.jsonObject }

    private fun JsonObject.text(key: String) = getValue(key).jsonPrimitive.content

    private val payload = ReadingPayload(
        householdId = HouseholdId.parseOrNull("9BYzAer6QtbStWaJLKusZT")!!,
        displayName = "Casa 7 ap 3",
        month = "2026-05",
        index = "776",
    ).toSignedValue()

    @Test
    fun `the corpus is the frozen one`() {
        assertEquals(30, curveCases.size)
        assertEquals(12, jwsCases.size)
        assertEquals("frozen-fixture", corpus.text("status"))
    }

    /**
     * The provider boundary. Not "returns false" — a 33-byte key legitimately
     * verifies on its first 32 bytes, and that is the library's documented
     * offset-based contract, not a defect. What must hold is that an answer
     * comes back at all.
     */
    @Test
    fun `no hostile curve input throws out of the provider call`() {
        for (case in curveCases) {
            val id = case.text("id")
            val publicKey = case.text("publicKeyHex").hexToBytes()
            val message = case.text("messageHex").hexToBytes()
            val signature = case.text("signatureHex").hexToBytes()
            try {
                ed25519Verify(publicKey, message, signature)
            } catch (failure: Throwable) {
                fail("$id (${case.text("reason")}) threw ${failure::class.simpleName}")
            }
        }
    }

    /**
     * The same inputs through the real envelope, where they would actually
     * arrive. Length is caught by `did:key` decoding before the curve is
     * reached; everything else has to survive the provider.
     */
    @Test
    fun `every hostile curve input is an invalid signature, never an exception`() {
        for (case in curveCases) {
            val id = case.text("id")
            val did = didFor(case.text("publicKeyHex").hexToBytes())
            val jws = Base64Url.encode(protectedHeaderBytes(did)) +
                ".." +
                Base64Url.encode(case.text("signatureHex").hexToBytes())
            val outcome = try {
                SigningEnvelope.verify(jws, payload)
            } catch (failure: Throwable) {
                fail("$id (${case.text("reason")}) threw ${failure::class.simpleName}")
            }
            assertIs<Verification.InvalidSignature>(outcome, "$id (${case.text("reason")})")
        }
    }

    @Test
    fun `every malformed detached JWS lands in its frozen state`() {
        for (case in jwsCases) {
            val id = case.text("id")
            val outcome = try {
                SigningEnvelope.verify(case.text("jws"), payload)
            } catch (failure: Throwable) {
                fail("$id (${case.text("reason")}) threw ${failure::class.simpleName}")
            }
            when (val expected = case.text("expected")) {
                "no-signature" -> assertEquals(
                    Verification.NoSignature,
                    outcome,
                    "$id (${case.text("reason")})",
                )

                "invalid-signature" -> assertIs<Verification.InvalidSignature>(
                    outcome,
                    "$id (${case.text("reason")})",
                )

                else -> fail("$id has an unknown expectation $expected")
            }
        }
    }

    /**
     * `DidKey.encode` refuses a wrong-length key, which is the point — so the
     * wrong-length cases are assembled the way a hostile peer would assemble
     * them, and the decoder gets to be the thing that says no.
     */
    private fun didFor(publicKey: ByteArray): String =
        "did:key:z" + Base58.encode(byteArrayOf(0xED.toByte(), 0x01) + publicKey)
}
