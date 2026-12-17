package ro.asistentlocatar.node

import java.security.MessageDigest
import java.util.HexFormat

internal data class FeedCursor(val generation: String, val position: Long) {
    override fun toString(): String = "$generation.$position"

    companion object {
        private val pattern = Regex("([0-9a-f]{32})\\.(0|[1-9][0-9]{0,18})")
        fun parse(wire: String): FeedCursor? {
            val parsed = pattern.matchEntire(wire) ?: return null
            return FeedCursor(parsed.groupValues[1], parsed.groupValues[2].toLongOrNull() ?: return null)
        }
    }
}

internal const val FEED_MAX_FRAMES = 32
internal const val FEED_MAX_BYTES = 262_144
internal val FEED_TOKEN_PATTERN = Regex("[0-9a-f]{64}")

internal fun readVerifier(token: String): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(HexFormat.of().parseHex(token)))

internal sealed interface DeviceFeed {
    data class Page(val frames: List<ByteArray>, val cursor: FeedCursor, val more: Boolean, val etag: String) : DeviceFeed
    data class Unchanged(val etag: String) : DeviceFeed
    data class Gap(val resume: FeedCursor) : DeviceFeed
    data object Unauthorized : DeviceFeed
    /** The token verified and the route is over its request allowance. */
    data object Limited : DeviceFeed
    data object Changed : DeviceFeed
    data object Unavailable : DeviceFeed
}
