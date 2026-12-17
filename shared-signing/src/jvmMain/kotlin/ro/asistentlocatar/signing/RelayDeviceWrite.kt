package ro.asistentlocatar.signing

import java.net.URI
import java.net.URISyntaxException
import java.security.MessageDigest
import java.util.Base64

/**
 * The phone's half of `relay-device-write-v1`: one authorized `PUT /r/1/m/{route}`.
 *
 * The signature base is rebuilt exactly as the relay rebuilds it, so the target is
 * the pinned external origin rather than anything a proxy reports.
 */
public object RelayDeviceWrite {
    public const val CONTENT_TYPE: String = "application/octet-stream"
    public const val VALIDITY_SECONDS: Long = 300

    private val route = Regex("[0-9a-f]{32}")
    private val keyId = Regex("[0-9a-f]{32}")
    private val operation = Regex("[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
    private val components = listOf("@method", "@target-uri", "content-type", "content-digest", "x-lazi-service", "x-lazi-operation")
    private val covered = components.joinToString(" ", "(", ")") { "\"$it\"" }

    public class Signed internal constructor(
        public val targetUri: String,
        public val contentDigest: String,
        public val signatureInput: String,
        public val signature: String,
    )

    public fun targetUri(origin: String, route: String): String {
        require(validOrigin(origin)) { "Not a pinned https origin" }
        require(this.route.matches(route)) { "Malformed route" }
        return "$origin/r/1/m/$route"
    }

    public fun contentDigest(body: ByteArray): String =
        "sha-256=:${Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(body))}:"

    public fun sign(
        origin: String,
        route: String,
        service: String,
        operation: String,
        body: ByteArray,
        created: Long,
        keyId: String,
        writer: HouseholdKey,
    ): Signed {
        val target = targetUri(origin, route)
        require(this.operation.matches(operation)) { "Malformed operation" }
        require(this.keyId.matches(keyId)) { "Malformed key id" }
        require(created in 0..99_999_999_999L) { "Malformed creation time" }
        require(service.startsWith("did:key:") && service.none { it.isWhitespace() || it == '"' }) { "Malformed service" }
        val digest = contentDigest(body)
        val parameters = "$covered;created=$created;expires=${created + VALIDITY_SECONDS};keyid=\"$keyId\";alg=\"ed25519\";tag=\"lazi-write-v1\""
        val values = listOf("PUT", target, CONTENT_TYPE, digest, service, operation)
        val base = (components.zip(values).map { (name, value) -> "\"$name\": $value" } + "\"@signature-params\": $parameters")
            .joinToString("\n")
        val signature = Base64.getEncoder().encodeToString(writer.signHttpMessage(base.encodeToByteArray()))
        return Signed(target, digest, "lazi=$parameters", "lazi=:$signature:")
    }

    /**
     * A canonical lowercase UUIDv7: the first scheduled release in Unix milliseconds,
     * then 74 bits taken from [random] (12 from its first two bytes, 62 from the rest).
     */
    public fun operation(firstReleaseMillis: Long, random: ByteArray): String {
        require(firstReleaseMillis in 0..0xffff_ffff_ffffL) { "Outside the UUIDv7 time range" }
        require(random.size == RANDOM_BYTES) { "Needs $RANDOM_BYTES random bytes" }
        fun byte(index: Int): Long = random[index].toLong() and 0xff
        val randA = ((byte(0) and 0x0f) shl 8) or byte(1)
        var randB = byte(2) and 0x3f
        for (index in 3 until RANDOM_BYTES) randB = (randB shl 8) or byte(index)
        val high = (firstReleaseMillis shl 16) or 0x7000L or randA
        val low = Long.MIN_VALUE or randB
        val hex = high.toULong().toString(16).padStart(16, '0') + low.toULong().toString(16).padStart(16, '0')
        return "${hex.substring(0, 8)}-${hex.substring(8, 12)}-${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20)}"
    }

    /** The first release time an operation discloses, or null when it is not a canonical UUIDv7. */
    public fun attemptStartMillis(operation: String): Long? =
        if (this.operation.matches(operation)) operation.replace("-", "").take(12).toLong(16) else null

    public const val RANDOM_BYTES: Int = 10

    internal fun validOrigin(origin: String): Boolean {
        val uri = try {
            URI(origin)
        } catch (_: URISyntaxException) {
            return false
        }
        val host = uri.host ?: return false
        val authority = if (uri.port == -1) host else "$host:${uri.port}"
        return uri.scheme == "https" && origin == "https://$authority" && uri.port != 443 &&
            (uri.port == -1 || uri.port in 1..65535) &&
            host.isNotEmpty() && host.all { it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '-' }
    }
}
