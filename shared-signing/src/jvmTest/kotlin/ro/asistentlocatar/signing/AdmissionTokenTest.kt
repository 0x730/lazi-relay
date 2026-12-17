package ro.asistentlocatar.signing

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class AdmissionTokenTest {
    @Test fun `the message bytes are fixed`() {
        val nonce = ByteArray(32) { 0 }
        val message = admissionMessage(epoch = 1, communityId = "ab", nonce = nonce)
        val expected = ByteArray(4 + 1 + 8 + 2 + 2 + 32)
        "LAZA".encodeToByteArray().copyInto(expected)
        expected[4] = 1
        expected[12] = 1
        expected[14] = 2
        expected[15] = 'a'.code.toByte()
        expected[16] = 'b'.code.toByte()
        assertContentEquals(expected, message)
    }

    @Test fun `a blinded request unblinds to a signature the issuer key verifies`() {
        val issuer = AdmissionIssuer.generate()
        val message = admissionMessage(epoch = 4, communityId = "bloc", nonce = ByteArray(32) { 7 })
        val held = blind(issuer.publicKey, message)
        val signature = unblind(issuer.publicKey, held, issuer.signBlinded(held.blinded))
        assertTrue(issuer.publicKey.verify(message, signature))
        // What the issuer was shown is not the token the relay will see.
        assertFalse(held.blinded.contentEquals(message))
        assertFalse(held.blinded.contentEquals(sha256(message)))
    }

    @Test fun `issuing a token returns only the header the relay can check`() {
        val issuer = AdmissionIssuer.generate()
        val again = assertNotNull(AdmissionIssuer.import(issuer.export()))
        val token = issueAdmissionToken(again, "bloc", epoch = 4)
        val decoded = assertNotNull(decodeAdmission(token))
        val message = decoded.first
        val signature = decoded.second
        assertEquals("bloc", parseAdmissionMessage(message)?.communityId)
        assertTrue(issuer.publicKey.verify(message, signature))
        val ledger = AdmissionLedger()
        assertEquals(AdmissionDecision.ACCEPTED, ledger.present(4, message))
        assertEquals(AdmissionDecision.SPENT, ledger.present(4, message))
    }

    @Test fun `a forged signature and another issuer both fail`() {
        val issuer = AdmissionIssuer.generate()
        val other = AdmissionIssuer.generate()
        val message = admissionMessage(epoch = 4, communityId = "bloc", nonce = ByteArray(32) { 3 })
        val held = blind(issuer.publicKey, message)
        val signature = unblind(issuer.publicKey, held, issuer.signBlinded(held.blinded))
        signature[0] = (signature[0].toInt() xor 1).toByte()
        assertFalse(issuer.publicKey.verify(message, signature))
        val intact = unblind(issuer.publicKey, held, issuer.signBlinded(held.blinded))
        assertFalse(other.publicKey.verify(message, intact))
    }

    @Test fun `a spent token is refused and an old epoch is dropped`() {
        val ledger = AdmissionLedger()
        val now = ledger.epochAt(1_700_000_000)
        val first = admissionMessage(now, "bloc", ByteArray(32) { 1 })
        val second = admissionMessage(now, "bloc", ByteArray(32) { 2 })
        assertEquals(AdmissionDecision.ACCEPTED, ledger.present(now, first))
        assertEquals(AdmissionDecision.SPENT, ledger.present(now, first))
        assertEquals(AdmissionDecision.ACCEPTED, ledger.present(now, second))
        assertEquals(AdmissionDecision.NOT_YET, ledger.present(now, admissionMessage(now + 2, "bloc", ByteArray(32) { 9 })))

        val later = now + 3
        val fresh = admissionMessage(later, "bloc", ByteArray(32) { 4 })
        assertEquals(AdmissionDecision.ACCEPTED, ledger.present(later, fresh))
        assertEquals(setOf(later), ledger.retainedEpochs())
        assertEquals(AdmissionDecision.EXPIRED, ledger.present(later, first))
    }

    @Test fun `two residents blinded apart do not present the same request`() {
        val issuer = AdmissionIssuer.generate()
        val one = blind(issuer.publicKey, admissionMessage(1, "bloc", ByteArray(32) { 1 }))
        val two = blind(issuer.publicKey, admissionMessage(1, "bloc", ByteArray(32) { 2 }))
        assertNotEquals(one.blinded.toList(), two.blinded.toList())
    }
}
