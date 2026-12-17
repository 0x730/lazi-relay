package ro.asistentlocatar.signing

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

/**
 * The phone's RFC 9421 signer against the independently generated, frozen
 * `relay-device-write-v1/vector.json` (card 0156). The vector was written by a
 * Python signer that shares no code with this module.
 */
class RelayDeviceWriteVectorTest {
    private val vector = Json.parseToJsonElement(
        File("../contracts/relay-device-write-v1/vector.json").readText(),
    ).jsonObject
    private val request = vector.getValue("request").jsonObject.mapValues { it.value.jsonPrimitive.content }
    private val body = Base64.getDecoder().decode(vector.getValue("bodyBase64").jsonPrimitive.content)
    private val writer = HouseholdKey.fromSeed(ByteArray(32) { it.toByte() })

    @Test
    fun theSignedRequestMatchesTheFrozenVectorByteForByte() {
        val signed = RelayDeviceWrite.sign(
            origin = "https://relay.example",
            route = "a".repeat(32),
            service = request.getValue("x-lazi-service"),
            operation = request.getValue("x-lazi-operation"),
            body = body,
            created = 1_796_472_000,
            keyId = "1".repeat(32),
            writer = writer,
        )
        assertEquals(request.getValue("@target-uri"), signed.targetUri)
        assertEquals(request.getValue("content-type"), RelayDeviceWrite.CONTENT_TYPE)
        assertEquals(request.getValue("content-digest"), signed.contentDigest)
        assertEquals(request.getValue("signature-input"), signed.signatureInput)
        assertEquals(request.getValue("signature"), signed.signature)
    }

    @Test
    fun theOperationIsAUuidV7FromTheFirstReleaseTimeAnd74RandomBits() {
        val random = byteArrayOf(0x0a, 0xbc.toByte(), 0x0d, 0xef.toByte(), 0x12, 0x34, 0x56, 0x78, 0x9a.toByte(), 0xbc.toByte())
        assertEquals(request.getValue("x-lazi-operation"), RelayDeviceWrite.operation(1_796_472_000_000, random))
        val other = RelayDeviceWrite.operation(1_796_472_000_000, ByteArray(10) { 0xff.toByte() })
        assertEquals("01a24613-4e00-7fff-bfff-ffffffffffff", other)
        assertEquals(1_796_472_000_000, RelayDeviceWrite.attemptStartMillis(other))
        assertNull(RelayDeviceWrite.attemptStartMillis("01a24613-4e00-4fff-bfff-ffffffffffff"))
        assertFailsWith<IllegalArgumentException> { RelayDeviceWrite.operation(-1, random) }
        assertFailsWith<IllegalArgumentException> { RelayDeviceWrite.operation(1, ByteArray(9)) }
    }

    @Test
    fun onlyAPinnedHttpsOriginAndARouteAreSigned() {
        for (origin in listOf(
            "http://relay.example", "https://Relay.example", "https://relay.example:443", "https://relay.example/",
            "https://relay.example/path", "https://user@relay.example",
        )) {
            assertFailsWith<IllegalArgumentException>(origin) {
                RelayDeviceWrite.sign(origin, "a".repeat(32), request.getValue("x-lazi-service"),
                    request.getValue("x-lazi-operation"), body, 1, "1".repeat(32), writer)
            }
        }
        assertEquals(
            "https://relay.example:8443/r/1/m/${"a".repeat(32)}",
            RelayDeviceWrite.sign("https://relay.example:8443", "a".repeat(32), request.getValue("x-lazi-service"),
                request.getValue("x-lazi-operation"), body, 1, "1".repeat(32), writer).targetUri,
        )
        assertFailsWith<IllegalArgumentException> {
            RelayDeviceWrite.sign("https://relay.example", "A".repeat(32), request.getValue("x-lazi-service"),
                request.getValue("x-lazi-operation"), body, 1, "1".repeat(32), writer)
        }
    }
}
