package ro.asistentlocatar.signing

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The published RFC 8785 suite, vendored under `signing-envelope-v1/jcs/`.
 *
 * Two vectors deviate, and the whole value of this file is that it pins the
 * deviation to **exactly one declared cause** — the NFC rule of §3 — rather
 * than letting "it differs" become a place where real bugs hide.
 */
class JcsPublishedVectorsTest {

    private fun input(name: String) = Vectors.json("jcs/input/$name.json")
    private fun expected(name: String) = Vectors.read("jcs/output/$name.json")

    private fun canonicalize(name: String): String {
        val value = assertNotNull(
            input(name).toSignedValueOrNull(),
            "$name should be inside the signed subset",
        )
        return Jcs.canonicalize(value).decodeToString()
    }

    @Test
    fun `french matches exactly - ordering ignores locale`() {
        // `péché` before `pêche` is wrong in French and correct here.
        assertEquals(expected("french"), canonicalize("french"))
    }

    @Test
    fun `unicode deviates, and the deviation is exactly NFC`() {
        // The vector exists to prove JCS does NOT normalise: `A` + U+030A stays
        // decomposed. This contract does normalise, so it must differ — and it
        // must differ by precisely one NFC application, nothing more.
        val ours = canonicalize("unicode")
        val published = expected("unicode")

        assertTrue(ours != published, "the declared deviation must actually occur")
        assertEquals(
            java.text.Normalizer.normalize(published, java.text.Normalizer.Form.NFC),
            ours,
            "our output must be the published output with NFC applied, and nothing else",
        )
    }

    @Test
    fun `weird deviates only by NFC moving one key, and ordering is by UTF-16 code unit`() {
        val ours = canonicalize("weird")
        val published = expected("weird")
        assertTrue(ours != published, "the declared deviation must actually occur")

        // Unnormalised, the euro sign precedes the smiley precedes the Hebrew
        // letter: 0x20AC < 0xD83D (a high surrogate) < 0xFB33. By code point it
        // would be euro < Hebrew < smiley, so this is the proof that ordering
        // is by UTF-16 code unit.
        assertTrue(
            published.indexOf("Euro Sign") < published.indexOf("Smiley"),
            "published: euro before smiley",
        )
        assertTrue(
            published.indexOf("Smiley") < published.indexOf("Hebrew"),
            "published: smiley before the Hebrew letter — code-unit order, not code-point",
        )
        assertTrue(
            Utf16CodeUnitOrder.compare("😂", "דּ") < 0,
            "U+1F602 must sort before U+FB33 by code unit",
        )

        // After NFC, U+FB33 decomposes to U+05D3 U+05BC — it is on the Unicode
        // composition-exclusion list, so NFC does not put it back — and 0x05D3
        // sorts before 0x20AC. The key moves ahead of the euro sign. This is
        // why §3 requires normalising BEFORE sorting.
        assertTrue(
            ours.indexOf("Hebrew") < ours.indexOf("Euro Sign"),
            "after NFC the Hebrew key must move ahead of the euro sign",
        )

        // Nothing else changed: same entries, same count.
        assertEquals(
            published.split("\",\"").size,
            ours.split("\",\"").size,
            "the deviation must be a reordering, not a change in content",
        )
    }

    @Test
    fun `the number vectors are rejected rather than serialised`() {
        // §2: a signed payload must contain no JSON numbers, `true`, `false` or
        // `null`. An implementation that silently canonicalises these is wrong
        // in the direction that matters, because the ECMAScript number clause
        // is where two implementations most easily disagree.
        for (name in listOf("arrays", "structures", "values")) {
            assertNull(
                input(name).toSignedValueOrNull(),
                "$name carries numbers or literals and must be refused",
            )
        }
    }
}
