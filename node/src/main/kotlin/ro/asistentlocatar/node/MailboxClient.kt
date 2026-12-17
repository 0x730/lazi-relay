package ro.asistentlocatar.node

import ro.asistentlocatar.core.port.MailboxProtocol
import java.net.HttpURLConnection
import java.net.URI

/**
 * The send half this repository has never had.
 *
 * `RemoteFileFetcher` could already GET a file; nothing could ever put a byte
 * anywhere. This publishes opaque bytes to a mailbox and collects what is there,
 * and it is the only reason two devices can reach each other without a person
 * carrying the message.
 *
 * Development client: plain HTTP to a local address, no admission credential.
 * A deployed service needs TLS, admission and a destination disclosure the
 * communications contract pins; none of that is claimed here.
 */
public class MailboxClient(
    private val baseUrl: String,
    // The relay's per-mailbox budget plus its framing. Set to the budget exactly,
    // a full mailbox exceeded this and `collect` returned an empty list — a mailbox
    // anyone holding the id could make unreadable, reported as though it were empty.
    private val maxResponseBytes: Int = 4_194_304 + 65_536,
    private val openConnection: (URI) -> HttpURLConnection = { it.toURL().openConnection() as HttpURLConnection },
) {
    init {
        require(baseUrl.startsWith("http://127.0.0.1:") || baseUrl.startsWith("https://")) {
            "A mailbox is reached over https, or over loopback in development"
        }
    }

    /**
     * @return the service's signed custody assertion, or null when refused.
     *
     * The caller verifies it rather than trusting it: a 201 is a status line, and
     * the assertion is the only part that means anything afterwards.
     */
    public fun publish(
        mailboxId: String,
        operationId: String,
        bytes: ByteArray,
        admission: String? = null,
    ): ro.asistentlocatar.core.comms.CustodyReceipt? {
        val connection = openConnection(URI.create("$baseUrl/m/$mailboxId"))
        return try {
            connection.requestMethod = "PUT"
            connection.doOutput = true
            connection.connectTimeout = 15_000
            connection.readTimeout = 15_000
            connection.setRequestProperty(MailboxProtocol.OPERATION_HEADER, operationId)
            if (admission != null) connection.setRequestProperty(MailboxProtocol.ADMISSION_HEADER, admission)
            connection.setFixedLengthStreamingMode(bytes.size)
            connection.outputStream.use { it.write(bytes) }
            // 200 is the same message arriving twice; both carry the original claim.
            if (connection.responseCode !in listOf(200, 201)) return null
            val jws = connection.getHeaderField(MailboxProtocol.CUSTODY_HEADER) ?: return null
            val assertion = connection.inputStream.use { it.readNBytes(16_384) }
            ro.asistentlocatar.core.comms.CustodyReceipt(assertion, jws)
        } finally {
            connection.disconnect()
        }
    }

    public companion object {
        /** A count, plus a length per entry. What a byte budget does not count. */
        public fun framingOverhead(entries: Int): Int = 4 + 4 * entries
    }

    public fun collect(mailboxId: String): List<ByteArray> {
        val connection = openConnection(URI.create("$baseUrl/m/$mailboxId"))
        return try {
            connection.requestMethod = "GET"
            connection.connectTimeout = 15_000
            connection.readTimeout = 15_000
            if (connection.responseCode != 200) return emptyList()
            val body = connection.inputStream.use { it.readNBytes(maxResponseBytes + 1) }
            // Never a silent empty: a response too large is a failure to report, and
            // an empty mailbox and an unreadable one must not look the same.
            if (body.size > maxResponseBytes) error("Mailbox response exceeds the size limit")
            MailboxFraming.decode(body).orEmpty()
        } finally {
            connection.disconnect()
        }
    }
}
