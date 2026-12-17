package ro.asistentlocatar.node

import ro.asistentlocatar.signing.DidKey
import java.net.URI
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.HexFormat
import java.util.UUID

internal data class DeviceRoute(
    val building: String, val route: String, val issuerDid: String, val origin: String, val serviceDid: String,
)

internal enum class RouteSeeding(val status: Int) {
    CREATED(201),
    UNCHANGED(200),
    CONFLICT(409),
    INVALID(400),
    CLOCK_UNAVAILABLE(503),
}

internal data class DeviceWrite(
    val origin: String,
    val keyId: String,
    val created: Long,
    val expires: Long,
    val signingBase: ByteArray,
    val signature: ByteArray,
) {
    fun verifies(writerDid: String): Boolean {
        val rawKey = DidKey.decodeOrNull(writerDid) ?: return false
        return try {
            val publicKey = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(KEY_PREFIX + rawKey))
            Signature.getInstance("Ed25519").run {
                initVerify(publicKey)
                update(signingBase)
                verify(signature)
            }
        } catch (_: java.security.GeneralSecurityException) {
            false
        }
    }

    companion object {
        const val CONTENT_TYPE = "application/octet-stream"
        private val KEY_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100")
        private val OPERATION = Regex("[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
        private val COMPONENTS = listOf("@method", "@target-uri", "content-type", "content-digest", "x-lazi-service", "x-lazi-operation")
        private val COVERED = COMPONENTS.joinToString(" ", "(", ")") { "\"$it\"" }
        private val INPUT = Regex(
            "lazi=" + Regex.escape(COVERED) + ";created=(0|[1-9][0-9]{0,11});expires=(0|[1-9][0-9]{0,11})" +
                ";keyid=\"([0-9a-f]{32})\";alg=\"ed25519\";tag=\"lazi-write-v1\"",
        )
        private val SIGNATURE = Regex("lazi=:([A-Za-z0-9+/]{86}==):")

        fun validOrigin(origin: String): Boolean {
            val uri = runCatching { URI(origin) }.getOrNull() ?: return false
            val host = uri.host ?: return false
            val authority = if (uri.port == -1) host else "$host:${uri.port}"
            return uri.scheme == "https" && uri.rawAuthority == authority && uri.rawPath.isEmpty() &&
                uri.rawQuery == null && uri.rawFragment == null && uri.port != 443 &&
                (uri.port == -1 || uri.port in 1..65535) && host == host.lowercase() &&
                host.all { it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '-' }
        }

        fun attemptStart(operation: String): Long? =
            if (OPERATION.matches(operation)) UUID.fromString(operation).mostSignificantBits ushr 16 else null

        fun digest(bytes: ByteArray): String =
            "sha-256=:${Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(bytes))}:"

        fun parse(
            origin: String, path: String, contentDigest: String, service: String, operation: String,
            input: String, encoded: String,
        ): DeviceWrite? {
            val params = INPUT.matchEntire(input) ?: return null
            val base64 = SIGNATURE.matchEntire(encoded)?.groupValues?.get(1) ?: return null
            val bytes = Base64.getDecoder().decode(base64)
            if (Base64.getEncoder().encodeToString(bytes) != base64) return null
            val values = listOf("PUT", origin + path, CONTENT_TYPE, contentDigest, service, operation)
            val lines = COMPONENTS.zip(values).map { (name, value) -> "\"$name\": $value" }
            val base = (lines + "\"@signature-params\": ${input.removePrefix("lazi=")}").joinToString("\n")
            val (_, created, expires, keyId) = params.groupValues
            return DeviceWrite(origin, keyId, created.toLong(), expires.toLong(), base.encodeToByteArray(), bytes)
        }
    }
}
