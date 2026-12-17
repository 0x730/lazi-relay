package ro.asistentlocatar.signing

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class SignedCollectionRecordTest {
    private fun decode(text: String): SignedValue.Obj? =
        SignedCollectionRecord.decodeOrNull(text.encodeToByteArray())

    @Test fun `flat records preserve string values and array order without coercion`() {
        val expected = SignedValue.Obj(linkedMapOf(
            "typ" to SignedValue.Text("candidate"),
            "records" to SignedValue.Arr(listOf(SignedValue.Text("z"), SignedValue.Text("a"), SignedValue.Text("a"))),
            "empty" to SignedValue.Arr(emptyList()),
        ))
        assertEquals(expected, decode(" \t\r\n{\"typ\":\"candidate\", \"records\": [\"z\", \"a\", \"a\"], \"empty\": []} \n"))
        assertEquals(SignedValue.Obj(emptyMap()), decode("{}"))
        assertEquals(signedObject("a" to "b"), decode("{\"a\":\"b\"}"))
    }

    @Test fun `arrays and scalars share strict string escape decoding`() {
        val value = "\"\\/\b\u000C\n\r\tA😀"
        val encoded = "\\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\uD83D\\uDE00"
        assertEquals(
            SignedValue.Obj(mapOf(
                "a" to SignedValue.Text(value),
                "b" to SignedValue.Arr(listOf(SignedValue.Text(value), SignedValue.Text("😀"))),
            )),
            decode("{\"a\":\"$encoded\",\"b\":[\"$encoded\",\"😀\"]}"),
        )
    }

    @Test fun `decoded duplicate object names reject across value shapes`() {
        listOf(
            "{\"a\":\"x\",\"a\":[\"y\"]}",
            "{\"a\":[\"x\"],\"\\u0061\":\"y\"}",
            "{\"\\u0061\":[],\"a\":[]}",
            "{\"😀\":[],\"\\uD83D\\uDE00\":[]}",
        ).forEach { assertNull(decode(it), it) }
    }

    @Test fun `only one flat object containing strings or string arrays is accepted`() {
        listOf(
            "", " ", "[]", "\"x\"", "null", "0", "true",
            "{\"a\":{}}", "{\"a\":0}", "{\"a\":true}", "{\"a\":false}", "{\"a\":null}",
            "{\"a\":[[]]}", "{\"a\":[{}]}", "{\"a\":[0]}", "{\"a\":[true]}", "{\"a\":[false]}", "{\"a\":[null]}",
            "{\"a\":[\"ok\",{}]}", "{\"a\":[\"x\",]}", "{\"a\":[,\"x\"]}", "{\"a\":[\"x\" \"y\"]}",
            "{\"a\":[\"x\"]", "{\"a\":[\"x\"}", "{\"a\":[]:[]}", "{\"a\":[],}",
            "{\"a\" []}", "{a:[]}", "{\"a\":[]}{}", "{\"a\":[]}x", "\uFEFF{}", "\u00A0{}",
            "{\"a\":[\u00A0\"x\"]}", "{\"a\":[] /* comment */}",
        ).forEach { assertNull(decode(it), it) }
    }

    @Test fun `malformed escapes and lone surrogates reject in keys scalars and arrays`() {
        val invalidStrings = listOf(
            "\\x", "\\u", "\\u123", "\\uZZZZ", "\\u-001", "\\u+061", "\\uD800", "\\uDC00",
            "\\uD800x", "\\uDC00\\uD800", "\\uD800\\uD800", "\n", "\t", "\u0000",
        )
        invalidStrings.forEach { value ->
            assertNull(decode("{\"$value\":[]}"), "key: $value")
            assertNull(decode("{\"a\":\"$value\"}"), "scalar: $value")
            assertNull(decode("{\"a\":[\"$value\"]}"), "array: $value")
        }
        assertNull(decode("{\"a\":[\"unterminated"))
        assertNull(decode("{\"a\":[\"dangling\\"))
    }

    @Test fun `invalid UTF8 rejects before parsing rather than inserting replacement characters`() {
        val invalidEncodings = listOf(
            byteArrayOf(0x80.toByte()),
            byteArrayOf(0xC0.toByte(), 0xAF.toByte()),
            byteArrayOf(0xE2.toByte(), 0x82.toByte()),
            byteArrayOf(0xED.toByte(), 0xA0.toByte(), 0x80.toByte()),
            byteArrayOf(0xF4.toByte(), 0x90.toByte(), 0x80.toByte(), 0x80.toByte()),
        )
        invalidEncodings.forEach { invalid ->
            val bytes = "{\"a\":[\"".encodeToByteArray() + invalid + "\"]}".encodeToByteArray()
            assertNull(SignedCollectionRecord.decodeOrNull(bytes))
        }
    }

    @Test fun `byte limit is inclusive and counts UTF8 bytes not decoded characters`() {
        assertEquals(16_384, SignedCollectionRecord.MAX_BYTES)
        val prefix = "{\"a\":[\""
        val suffix = "\"]}"
        val overhead = (prefix + suffix).encodeToByteArray().size
        val ascii = prefix + "x".repeat(SignedCollectionRecord.MAX_BYTES - overhead) + suffix
        assertEquals(SignedCollectionRecord.MAX_BYTES, ascii.encodeToByteArray().size)
        assertNotNull(decode(ascii))
        assertNull(decode(ascii + " "))
        val multibyte = prefix + "é".repeat((SignedCollectionRecord.MAX_BYTES - overhead) / 2) + suffix
        assertNotNull(decode(multibyte))
        assertNull(decode(multibyte.replace("é", "😀")))
        assertNull(SignedCollectionRecord.decodeOrNull(ByteArray(SignedCollectionRecord.MAX_BYTES + 1)))
        assertNull(SignedCollectionRecord.decodeOrNull(byteArrayOf()))
    }

    @Test fun `existing string only records and protected header grammar still reject arrays`() {
        listOf("{\"a\":[]}", "{\"a\":[\"x\"]}", "{\"alg\":\"EdDSA\",\"kid\":[\"x\"]}").forEach {
            assertNull(SignedStringRecord.decodeOrNull(it.encodeToByteArray()), it)
            assertNull(FlatJson.parseStringMapOrNull(it), it)
        }
        assertEquals(mapOf("a" to "😀"), SignedStringRecord.decodeOrNull("{\"a\":\"\\uD83D\\uDE00\"}".encodeToByteArray()))
    }
}
