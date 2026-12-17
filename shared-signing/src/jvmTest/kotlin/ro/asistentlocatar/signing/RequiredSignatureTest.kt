package ro.asistentlocatar.signing

import kotlin.test.Test
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertEquals

class RequiredSignatureTest {
    private val seed = ByteArray(32) { 17 }
    private val key = HouseholdKey.fromSeed(seed)
    private val payload = signedObject("request" to "synthetic")
    private fun signHeader(header: String): String {
        val encoded = Base64Url.encode(header.encodeToByteArray())
        val input = "$encoded.${Base64Url.encode(Jcs.canonicalize(payload))}".encodeToByteArray()
        return "$encoded..${Base64Url.encode(ed25519Sign(seed,input))}"
    }
    @Test fun `correctly signed unsupported or ambiguous headers are refused for authority`() {
        val badHeaders = listOf("{\"alg\":\"EdDSA\",\"kid\":\"${key.did}\",\"extra\":\"x\"}",
            "{\"alg\":\"EdDSA\",\"kid\":\"${key.did}\",\"kid\":\"${key.did}\"}",
            "{\"alg\":\"EdDSA\",\"kid\":\"${key.did}\",\"crit\":\"x\"}",
            "{\"alg\":\"EdDSA\",\"kid\":\"${key.did}\",\"b64\":\"false\"}")
        badHeaders.forEach { assertIs<Verification.InvalidSignature>(SigningEnvelope.verifyRequired(signHeader(it),payload,key.did)) }
        assertIs<Verification.Valid>(SigningEnvelope.verifyRequired(key.sign(payload),payload,key.did))
        // The authority extension policy does not rewrite ordinary artifact policy.
        assertIs<Verification.Valid>(SigningEnvelope.verify(signHeader(badHeaders.first()),payload))
    }
    @Test fun `authority signatures require canonical encoding and bounded input`() {
        val signature = key.sign(payload)
        val parts = signature.split(".")
        assertIs<Verification.InvalidSignature>(SigningEnvelope.verifyRequired(parts[0] + "=.." + parts[2],payload,key.did))
        assertIs<Verification.InvalidSignature>(SigningEnvelope.verifyRequired(parts[0] + ".." + parts[2] + "=",payload,key.did))
        assertIs<Verification.InvalidSignature>(SigningEnvelope.verifyRequired("x".repeat(513),payload,key.did))
        assertIs<Verification.InvalidSignature>(SigningEnvelope.verifyRequired(null,payload,key.did))
        assertEquals(mapOf("a" to "😀"),SignedStringRecord.decodeOrNull("{\"a\":\"\\uD83D\\uDE00\"}".encodeToByteArray()))
    }
    @Test fun `strict string record parser rejects duplicate names controls and invalid Unicode`() {
        listOf("{\"a\":\"x\",\"a\":\"y\"}","{\"a\":\"x\",\"\\u0061\":\"y\"}",
            "{\"a\":\"\n\"}","{\"a\":\"\\uD800\"}","{\"a\":\"\\u-001\"}","{\"a\":\"\\u+061\"}","\u00a0{}").forEach {
            assertNull(SignedStringRecord.decodeOrNull(it.encodeToByteArray()))
        }
    }
}
