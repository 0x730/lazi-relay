package ro.asistentlocatar.signing

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File

/**
 * Test-side plumbing for the committed vectors.
 *
 * The vectors live in the spec workspace, not in this module, because they are
 * part of the contract rather than part of this implementation — the whole
 * point is that a second implementation can be checked against them without
 * running any of this code.
 */
internal object Vectors {

    /**
     * Walk up to the repository root. The tests must not depend on the working
     * directory Gradle happens to hand them.
     */
    private val root: File by lazy {
        generateSequence(File(".").absoluteFile) { it.parentFile }
            .first { File(it, "settings.gradle.kts").exists() }
    }

    val dir: File get() = File(root, "contracts/signing-envelope-v1")

    fun read(relative: String): String = File(dir, relative).readText()

    fun json(relative: String): JsonElement = Json.parseToJsonElement(read(relative))

    /** The keypair the vectors were generated with. Published; never a real one. */
    fun key(): HouseholdKey = HouseholdKey.fromSeed(
        json("vectors.json").jsonObject["privateKeySeedHex"]!!.jsonPrimitive.content.hexToBytes(),
    )
}

// Hand-rolled rather than the stdlib's, which is still experimental and would
// need an opt-in in every test that touches a vector.
internal fun String.hexToBytes(): ByteArray =
    chunked(2).map { it.toInt(16).toByte() }.toByteArray()

internal fun ByteArray.toHex(): String =
    joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }

/**
 * §2's rejection rule, at the one boundary where arbitrary JSON arrives.
 *
 * Production code cannot express a number at all — [SignedValue] has no case
 * for one — so this is where "MUST reject rather than serialise" is actually
 * executable. Returns null for any document containing a number, `true`,
 * `false` or `null`.
 */
internal fun JsonElement.toSignedValueOrNull(): SignedValue? = when (this) {
    is JsonObject -> {
        val converted = entries.map { (key, value) -> key to value.toSignedValueOrNull() }
        if (converted.any { it.second == null }) null
        else SignedValue.Obj(converted.associate { (key, value) -> key to value!! })
    }

    is JsonArray -> {
        val converted = map { it.toSignedValueOrNull() }
        if (converted.any { it == null }) null else SignedValue.Arr(converted.map { it!! })
    }

    is JsonPrimitive -> if (isString) SignedValue.Text(content) else null
    else -> null
}
