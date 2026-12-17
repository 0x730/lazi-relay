package ro.asistentlocatar.node

import ro.asistentlocatar.core.port.MailboxProtocol
import ro.asistentlocatar.signing.AdmissionIssuer
import ro.asistentlocatar.signing.HouseholdKey
import ro.asistentlocatar.signing.admissionMessage
import ro.asistentlocatar.signing.blind
import ro.asistentlocatar.signing.unblind
import java.net.HttpURLConnection
import java.net.URI
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

class AdmissionRelayTest {
    private val signer = CustodySigner(HouseholdKey.fromSeed(ByteArray(32) { 7 }))
    private val issuerDid = "did:key:z6MkkcZGVeYS1idCaC9obR77Mx6nNCxUjckeAowX2wuWFi8T"
    private val mailbox = "1a2b3c4d5e6f708192a3b4c5d6e7f809"
    private val now = 1_700_000_000L

    @Test fun `a registered community names each way a token can fail`() {
        val issuer = AdmissionIssuer.generate()
        SqliteMailbox.inMemory({ now }, signer).use { store ->
            val registry = CommunityRegistry(store, { now })
            registry.register(
                "demo7f3a", issuerDid, mailbox,
                issuer.publicKey.modulusText(), issuer.publicKey.exponentText(),
            )
            val service = MailboxService(store, registry = registry, operatorToken = "operator-secret-token-at-least-32")
            service.start()
            try {
                val base = "http://127.0.0.1:${service.boundPort}"
                val body = frame()
                assertEquals("forged", refusal(base, body, null))

                val epoch = now / 86_400
                val message = admissionMessage(epoch, "demo7f3a", ByteArray(32) { 4 })
                val held = blind(issuer.publicKey, message)
                val token = encodeAdmission(message, unblind(issuer.publicKey, held, issuer.signBlinded(held.blinded)))
                assertEquals(201, code(base, body, token, "op-ok"))
                assertEquals("spent", refusal(base, body, token, "op-again"))

                val stale = admissionMessage(epoch - 3, "demo7f3a", ByteArray(32) { 5 })
                val staleHeld = blind(issuer.publicKey, stale)
                val staleToken = encodeAdmission(stale, unblind(issuer.publicKey, staleHeld, issuer.signBlinded(staleHeld.blinded)))
                assertEquals("expired", refusal(base, body, staleToken, "op-old"))

                val other = admissionMessage(epoch, "other-building", ByteArray(32) { 6 })
                val otherHeld = blind(issuer.publicKey, other)
                val otherToken = encodeAdmission(other, unblind(issuer.publicKey, otherHeld, issuer.signBlinded(otherHeld.blinded)))
                assertEquals("community", refusal(base, body, otherToken, "op-other"))
            } finally {
                service.stop()
            }
        }
    }

    private fun refusal(base: String, body: ByteArray, token: String?, operation: String = "op-${token?.length ?: 0}"): String {
        val connection = put(base, body, token, operation)
        assertNotNull(connection)
        return connection.getHeaderField(MailboxProtocol.REFUSAL_HEADER)
    }

    private fun code(base: String, body: ByteArray, token: String, operation: String): Int =
        put(base, body, token, operation).responseCode

    private fun put(base: String, body: ByteArray, token: String?, operation: String): HttpURLConnection {
        val connection = URI.create("$base/m/$mailbox").toURL().openConnection() as HttpURLConnection
        connection.requestMethod = "PUT"
        connection.doOutput = true
        connection.setRequestProperty(MailboxProtocol.OPERATION_HEADER, operation)
        if (token != null) connection.setRequestProperty(MailboxProtocol.ADMISSION_HEADER, token)
        connection.setFixedLengthStreamingMode(body.size)
        connection.outputStream.use { it.write(body) }
        connection.responseCode
        return connection
    }
}
