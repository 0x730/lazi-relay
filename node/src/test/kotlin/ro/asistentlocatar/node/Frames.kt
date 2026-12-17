package ro.asistentlocatar.node

import ro.asistentlocatar.artifacts.CommunityEnvelopeProfile

/**
 * A frame of exactly [size] bytes, shaped the way the store now insists on.
 *
 * Every test that once published `byteArrayOf(1, 2, 3)` publishes one of these
 * instead, because the store refuses anything that is not ciphertext-shaped —
 * card 0143. The bytes inside are synthetic and open to nothing, which is the
 * point: the store never tries, and these tests are about the mailbox rather
 * than about cryptography.
 *
 * [fill] is what makes two frames of the same size different bytes, which the
 * conflict and byte-for-byte tests need.
 */
internal fun frame(size: Int = 61, fill: Byte = 1): ByteArray {
    require(size >= 61) { "The smallest frame this system seals is 61 bytes" }
    return CommunityEnvelopeProfile.encode(ByteArray(32) { fill }, ByteArray(size - 44) { fill })
}

/**
 * A frame carrying [payload] where the ciphertext would be.
 *
 * For the two tests that need to find their own bytes again on the relay's disk
 * or in its answer. The payload is readable, which real ciphertext would not be —
 * that is deliberate and harmless here, because those tests ask what the relay
 * *wrote down*, not whether anything was encrypted. The store never looks past
 * the header either way.
 */
internal fun frameOf(payload: ByteArray, fill: Byte = 1): ByteArray {
    val ciphertext = if (payload.size >= 17) payload else payload + ByteArray(17 - payload.size) { fill }
    return CommunityEnvelopeProfile.encode(ByteArray(32) { fill }, ciphertext)
}
