package ro.asistentlocatar.signing

import org.bouncycastle.crypto.DataLengthException
import org.bouncycastle.crypto.engines.RSABlindingEngine
import org.bouncycastle.crypto.engines.RSAEngine
import org.bouncycastle.crypto.generators.RSABlindingFactorGenerator
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator
import org.bouncycastle.crypto.params.RSABlindingParameters
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters
import org.bouncycastle.crypto.params.RSAKeyParameters
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters
import java.math.BigInteger
import java.security.SecureRandom
import java.util.Base64

/**
 * A publish permit the relay can check without learning which resident asked for it.
 *
 * Chaum's RSA blind signature, full-domain hash SHA-256, through BouncyCastle.
 * The administrator signs a blinded representative. The resident unblinds it.
 * The relay verifies the unblinded signature against the community's public key
 * and remembers the message digest until the epoch rolls. The signed request the
 * administrator saw is not the token the relay sees.
 *
 * The Ed25519 `did:key` a community already has is a different key. This one
 * exists only to admit publishes.
 */
public class AdmissionIssuer private constructor(
    public val publicKey: AdmissionPublicKey,
    private val privateKey: RSAPrivateCrtKeyParameters,
) {
    public fun signBlinded(blinded: ByteArray): ByteArray = rsa(privateKey, sign = true, blinded)

    /** The private key, for the vault. Not a token and not a public registration. */
    public fun export(): ByteArray = encodeParts(listOf(
        privateKey.modulus, privateKey.publicExponent, privateKey.exponent,
        privateKey.p, privateKey.q, privateKey.dp, privateKey.dq, privateKey.qInv,
    ))

    public companion object {
        public fun generate(random: SecureRandom = SecureRandom()): AdmissionIssuer {
            val generator = RSAKeyPairGenerator()
            generator.init(RSAKeyGenerationParameters(BigInteger.valueOf(65537), random, 2048, 112))
            val pair = generator.generateKeyPair()
            val public = pair.public as RSAKeyParameters
            return AdmissionIssuer(
                AdmissionPublicKey(public.modulus, public.exponent),
                pair.private as RSAPrivateCrtKeyParameters,
            )
        }

        /** Null when the bytes are not an exported issuer. */
        public fun import(bytes: ByteArray): AdmissionIssuer? {
            val parts = decodeParts(bytes) ?: return null
            if (parts.size != 8) return null
            return try {
                AdmissionIssuer(
                    AdmissionPublicKey(parts[0], parts[1]),
                    RSAPrivateCrtKeyParameters(parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6], parts[7]),
                )
            } catch (_: IllegalArgumentException) {
                null
            }
        }
    }
}

public class AdmissionPublicKey(
    public val modulus: BigInteger,
    public val exponent: BigInteger,
) {
    public fun modulusText(): String = unsigned(modulus)
    public fun exponentText(): String = unsigned(exponent)

    public companion object {
        public fun decode(modulusText: String, exponentText: String): AdmissionPublicKey? {
            val modulus = unsigned(modulusText) ?: return null
            val exponent = unsigned(exponentText) ?: return null
            if (modulus.signum() <= 0 || exponent.signum() <= 0) return null
            return AdmissionPublicKey(modulus, exponent)
        }

        private fun unsigned(text: String): BigInteger? = try {
            val bytes = Base64.getUrlDecoder().decode(text)
            if (bytes.isEmpty()) null else BigInteger(1, bytes)
        } catch (_: IllegalArgumentException) {
            null
        }
    }
    public fun verify(message: ByteArray, signature: ByteArray): Boolean = try {
        val recovered = rsa(RSAKeyParameters(false, modulus, exponent), sign = false, signature)
        val expected = BigInteger(1, representative(sha256(message), modulus))
        expected == BigInteger(1, recovered)
    } catch (_: DataLengthException) {
        false
    }
}

/**
 * What the resident keeps while the administrator signs, and what they send.
 *
 * [factor] never leaves the device. [blinded] is the only bytes the issuer sees.
 */
public class HeldBlinding(
    public val factor: BigInteger,
    public val blinded: ByteArray,
)

public fun blind(publicKey: AdmissionPublicKey, message: ByteArray, random: SecureRandom = SecureRandom()): HeldBlinding {
    val key = RSAKeyParameters(false, publicKey.modulus, publicKey.exponent)
    val factors = RSABlindingFactorGenerator()
    factors.init(key)
    val factor = factors.generateBlindingFactor()
    val engine = RSABlindingEngine()
    engine.init(true, RSABlindingParameters(key, factor))
    val input = representative(sha256(message), publicKey.modulus)
    return HeldBlinding(factor, engine.processBlock(input, 0, input.size))
}

public fun unblind(publicKey: AdmissionPublicKey, held: HeldBlinding, blindedSignature: ByteArray): ByteArray {
    val key = RSAKeyParameters(false, publicKey.modulus, publicKey.exponent)
    val engine = RSABlindingEngine()
    engine.init(false, RSABlindingParameters(key, held.factor))
    return engine.processBlock(blindedSignature, 0, blindedSignature.size)
}

/**
 * A token this device can attach, having both blinded and signed.
 *
 * The blinded block is not returned. A caller that kept it could match the
 * token back to the request, which is the link the construction exists to avoid.
 */
public fun issueAdmissionToken(
    issuer: AdmissionIssuer,
    communityId: String,
    epoch: Long,
    random: SecureRandom = SecureRandom(),
): String {
    val nonce = ByteArray(32).also { random.nextBytes(it) }
    val message = admissionMessage(epoch, communityId, nonce)
    val held = blind(issuer.publicKey, message, random)
    val signature = unblind(issuer.publicKey, held, issuer.signBlinded(held.blinded))
    return encodeAdmission(message, signature)
}

/** `X-Lazi-Admission`: a 2-byte length, the message, then the signature, base64url. */
public fun encodeAdmission(message: ByteArray, signature: ByteArray): String {
    val out = ByteArray(2 + message.size + signature.size)
    out[0] = (message.size ushr 8).toByte()
    out[1] = message.size.toByte()
    message.copyInto(out, 2)
    signature.copyInto(out, 2 + message.size)
    return Base64.getUrlEncoder().withoutPadding().encodeToString(out)
}

/** Null when the text is not an admission header. */
public fun decodeAdmission(text: String): Pair<ByteArray, ByteArray>? {
    val bytes = try {
        Base64.getUrlDecoder().decode(text)
    } catch (_: IllegalArgumentException) {
        return null
    }
    if (bytes.size < 3) return null
    val length = ((bytes[0].toInt() and 255) shl 8) or (bytes[1].toInt() and 255)
    if (length !in 1 until bytes.size - 1) return null
    return bytes.copyOfRange(2, 2 + length) to bytes.copyOfRange(2 + length, bytes.size)
}

private fun encodeParts(parts: List<BigInteger>): ByteArray {
    val body = parts.map { unsignedBytes(it) }
    var size = 1
    body.forEach { size += 2 + it.size }
    val out = ByteArray(size)
    out[0] = 1
    var at = 1
    for (part in body) {
        out[at] = (part.size ushr 8).toByte()
        out[at + 1] = part.size.toByte()
        part.copyInto(out, at + 2)
        at += 2 + part.size
    }
    return out
}

private fun decodeParts(bytes: ByteArray): List<BigInteger>? {
    if (bytes.isEmpty() || bytes[0] != 1.toByte()) return null
    val parts = mutableListOf<BigInteger>()
    var at = 1
    while (at + 2 <= bytes.size) {
        val length = ((bytes[at].toInt() and 255) shl 8) or (bytes[at + 1].toInt() and 255)
        at += 2
        if (length <= 0 || at + length > bytes.size) return null
        parts += BigInteger(1, bytes.copyOfRange(at, at + length))
        at += length
    }
    return if (at == bytes.size) parts else null
}

private fun unsignedBytes(value: BigInteger): ByteArray {
    val bytes = value.toByteArray()
    return if (bytes.size > 1 && bytes[0] == 0.toByte()) bytes.copyOfRange(1, bytes.size) else bytes
}

/**
 * The bytes that are hashed and signed.
 *
 * `LAZA`, version 1, epoch as 8 big-endian bytes, the community id, 32-byte nonce.
 */
public data class ParsedAdmission(val epoch: Long, val communityId: String)

/** Null when the bytes are not an admission message. */
public fun parseAdmissionMessage(message: ByteArray): ParsedAdmission? {
    if (message.size < 15 + 32) return null
    if (!message.copyOfRange(0, 4).contentEquals("LAZA".encodeToByteArray())) return null
    if (message[4] != 1.toByte()) return null
    var epoch = 0L
    for (i in 0 until 8) epoch = (epoch shl 8) or (message[5 + i].toLong() and 255)
    val idLength = ((message[13].toInt() and 255) shl 8) or (message[14].toInt() and 255)
    if (idLength !in 1..128 || message.size != 15 + idLength + 32) return null
    val communityId = message.copyOfRange(15, 15 + idLength).decodeToString()
    return ParsedAdmission(epoch, communityId)
}

/**
 * Whether [tokenEpoch] is inside the window [nowEpoch] accepts.
 *
 * [AdmissionDecision.ACCEPTED] here means the epoch is current or the one
 * before it. Whether that token was already spent is the caller's record.
 */
public fun classifyAdmissionEpoch(nowEpoch: Long, tokenEpoch: Long): AdmissionDecision = when {
    tokenEpoch > nowEpoch -> AdmissionDecision.NOT_YET
    tokenEpoch < nowEpoch - 1 -> AdmissionDecision.EXPIRED
    else -> AdmissionDecision.ACCEPTED
}

public fun admissionMessage(epoch: Long, communityId: String, nonce: ByteArray): ByteArray {
    require(epoch >= 0)
    require(communityId.isNotEmpty() && communityId.length <= 128)
    require(nonce.size == 32)
    val id = communityId.encodeToByteArray()
    val out = ByteArray(4 + 1 + 8 + 2 + id.size + 32)
    "LAZA".encodeToByteArray().copyInto(out, 0)
    out[4] = 1
    var shift = 56
    for (i in 0 until 8) {
        out[5 + i] = (epoch ushr shift).toByte()
        shift -= 8
    }
    out[13] = (id.size ushr 8).toByte()
    out[14] = id.size.toByte()
    id.copyInto(out, 15)
    nonce.copyInto(out, 15 + id.size)
    return out
}

public enum class AdmissionDecision { ACCEPTED, SPENT, EXPIRED, NOT_YET }

/**
 * The relay's memory of tokens it has already accepted.
 *
 * One epoch is `epochSeconds` long. The current epoch and the one before it are
 * kept, so a token signed near the boundary still works. Everything older is
 * dropped, which is what keeps the set from growing with the life of the relay.
 */
public class AdmissionLedger(
    private val epochSeconds: Long = 86_400,
) {
    private val spent = HashMap<Long, MutableSet<ByteArrayKey>>()

    public fun epochAt(unixSeconds: Long): Long = unixSeconds / epochSeconds

    public fun present(nowEpoch: Long, message: ByteArray): AdmissionDecision {
        val epoch = parseAdmissionMessage(message)?.epoch ?: return AdmissionDecision.EXPIRED
        when (val window = classifyAdmissionEpoch(nowEpoch, epoch)) {
            AdmissionDecision.ACCEPTED -> Unit
            else -> return window
        }
        dropOlderThan(nowEpoch - 1)
        val key = ByteArrayKey(sha256(message))
        val bucket = spent.getOrPut(epoch) { HashSet() }
        if (!bucket.add(key)) return AdmissionDecision.SPENT
        return AdmissionDecision.ACCEPTED
    }

    public fun retainedEpochs(): Set<Long> = spent.keys.toSet()

    private fun dropOlderThan(oldest: Long) {
        spent.keys.retainAll { it >= oldest }
    }
}

private class ByteArrayKey(private val bytes: ByteArray) {
    override fun equals(other: Any?): Boolean = other is ByteArrayKey && bytes.contentEquals(other.bytes)
    override fun hashCode(): Int = bytes.contentHashCode()
}

/** Left-pad the hash so it is a defined integer strictly smaller than the modulus. */
private fun representative(hash: ByteArray, modulus: BigInteger): ByteArray {
    val width = (modulus.bitLength() + 7) / 8 - 1
    require(hash.size <= width)
    return ByteArray(width).also { hash.copyInto(it, width - hash.size) }
}

private fun unsigned(value: BigInteger): String {
    val bytes = value.toByteArray()
    val stripped = if (bytes.size > 1 && bytes[0] == 0.toByte()) bytes.copyOfRange(1, bytes.size) else bytes
    return Base64.getUrlEncoder().withoutPadding().encodeToString(stripped)
}

private fun rsa(key: RSAKeyParameters, sign: Boolean, block: ByteArray): ByteArray {
    val engine = RSAEngine()
    engine.init(sign, key)
    return engine.processBlock(block, 0, block.size)
}
