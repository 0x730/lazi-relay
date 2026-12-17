package ro.asistentlocatar.artifacts

import ro.asistentlocatar.core.domain.EnrollmentEnvelopeContext
import ro.asistentlocatar.signing.Base64Url
import ro.asistentlocatar.signing.CanonicalDigest
import ro.asistentlocatar.signing.DidKey
import ro.asistentlocatar.signing.HouseholdKey
import ro.asistentlocatar.signing.Jcs
import ro.asistentlocatar.signing.SignedStringRecord
import ro.asistentlocatar.signing.SignedValue
import ro.asistentlocatar.signing.SigningEnvelope
import ro.asistentlocatar.signing.Verification

/** Signed records carried inside the HPKE enrollment request and response. */
public object RelayEnrollment {
    public const val REGISTRATION: String = "lazi.relay-writer.v1"
    public const val GRANT: String = "lazi.relay-grant.v1"
    public const val GRANT_WITH_READER: String = "lazi.relay-grant.v2"
    private const val INVITATION = "lazi.relay-invite.v1"
    private const val JOIN = "lazi.relay-join.v1"
    private val id = Regex("[0-9a-f]{32}")
    private val key = Regex("[0-9a-f]{64}")
    private val building = Regex("[A-Za-z0-9_-]{1,128}")
    private val epoch = Regex("[1-9][0-9]{0,11}")
    private val invitationFields = setOf("typ", "building", "origin", "service", "issuer", "invite", "pending", "requestKey", "expires")
    private val joinFields = setOf("typ", "invitationDigest", "request", "resident", "writer", "keyId", "replyKey", "dwelling", "approvalDigest")
    private val registrationFields = setOf("typ", "building", "origin", "service", "route", "keyId", "writer", "expires")

    /** The path of a forwardable invitation link. The record travels in the fragment, never to a server. */
    public const val LINK_PATH: String = "/ir"

    public fun invitationRecord(
        building: String, origin: String, service: String, issuer: String, invite: String, pending: String,
        requestKey: String, expires: Long,
    ): Map<String, String> = mapOf(
        "typ" to INVITATION, "building" to building, "origin" to origin, "service" to service, "issuer" to issuer,
        "invite" to invite, "pending" to pending, "requestKey" to requestKey, "expires" to expires.toString(),
    )

    public fun joinRecord(
        invitation: Map<String, String>, request: String, resident: String, writer: String, keyId: String,
        replyKey: String, dwelling: String, approvalDigest: String,
    ): Map<String, String> = mapOf(
        "typ" to JOIN, "invitationDigest" to CanonicalDigest.sha256Hex(canonical(invitation)), "request" to request,
        "resident" to resident, "writer" to writer, "keyId" to keyId, "replyKey" to replyKey, "dwelling" to dwelling,
        "approvalDigest" to approvalDigest,
    )

    /** What the issuer registers for an authenticated join. The relay never sees the request digest. */
    public fun registrationRecord(
        invitation: Map<String, String>, route: String, keyId: String, writer: String, expires: Long,
    ): Map<String, String> = mapOf(
        "typ" to REGISTRATION, "building" to invitation.getValue("building"), "origin" to invitation.getValue("origin"),
        "service" to invitation.getValue("service"), "route" to route, "keyId" to keyId, "writer" to writer,
        "expires" to expires.toString(),
    )

    public fun grantRecord(
        registration: Map<String, String>, requestDigest: String, grantExpires: Long, readToken: String,
    ): Map<String, String> = registration + mapOf(
        "typ" to GRANT_WITH_READER, "requestDigest" to requestDigest, "grantExpires" to grantExpires.toString(),
        "readToken" to readToken,
    )

    /** `https://<host>/ir#<record>.<signature>`, both base64url. */
    public fun invitationLink(linkOrigin: String, record: ByteArray, issuerJws: String): String =
        "$linkOrigin$LINK_PATH#${Base64Url.encode(record)}.${Base64Url.encode(issuerJws.encodeToByteArray())}"

    /** The invitation bytes and issuer signature a link carries, or null for any other text. Not yet verified. */
    public fun fromLink(text: String): Pair<ByteArray, String>? {
        val trimmed = text.trim()
        if (!trimmed.startsWith("https://") || trimmed.length > 4096) return null
        val hash = trimmed.indexOf('#')
        if (hash < 0 || !trimmed.substring(0, hash).endsWith(LINK_PATH)) return null
        val parts = trimmed.substring(hash + 1).split('.')
        if (parts.size != 2) return null
        val record = Base64Url.decodeOrNull(parts[0])?.takeIf { Base64Url.encode(it) == parts[0] } ?: return null
        val signature = Base64Url.decodeOrNull(parts[1])?.takeIf { Base64Url.encode(it) == parts[1] } ?: return null
        return record to signature.decodeToString()
    }

    public fun canonical(fields: Map<String, String>): ByteArray = Jcs.canonicalize(payload(fields))

    public fun sign(fields: Map<String, String>, signer: HouseholdKey): String = signer.sign(payload(fields))

    public fun verifies(fields: Map<String, String>, signature: String?, did: String): Boolean =
        DidKey.decodeOrNull(did) != null && SigningEnvelope.verifyRequired(signature, payload(fields), did) is Verification.Valid

    public fun decode(bytes: ByteArray): Map<String, String>? =
        SignedStringRecord.decodeOrNull(bytes)?.takeIf { canonical(it).contentEquals(bytes) }

    public fun invitation(
        record: ByteArray, signature: String?, issuer: String, origin: String, service: String, expectedBuilding: String, now: Long,
    ): Map<String, String>? = decode(record)?.takeIf {
        it.keys == invitationFields && it["typ"] == INVITATION && it["issuer"] == issuer &&
            it["origin"] == origin && it["service"] == service && DidKey.decodeOrNull(service) != null &&
            it["building"] == expectedBuilding && building.matches(expectedBuilding) && id.matches(it.getValue("invite")) &&
            id.matches(it.getValue("pending")) && key.matches(it.getValue("requestKey")) &&
            seconds(it.getValue("expires"))?.let { expiry -> expiry > now && expiry <= now + 86_400 } == true &&
            CommunityEnvelopes.acceptsRecipient(hex(it.getValue("requestKey"))) && verifies(it, signature, issuer)
    }

    public fun requestContext(invitation: Map<String, String>): EnrollmentEnvelopeContext.Request =
        EnrollmentEnvelopeContext.Request(
            invitation.getValue("invite"), invitation.getValue("building"),
            CanonicalDigest.sha256Hex(hex(invitation.getValue("requestKey"))),
        )

    public fun responseContext(invitation: Map<String, String>, join: Map<String, String>): EnrollmentEnvelopeContext.Response =
        EnrollmentEnvelopeContext.Response(
            invitation.getValue("invite"), CanonicalDigest.sha256Hex(canonical(join)),
            CanonicalDigest.sha256Hex(hex(join.getValue("replyKey"))),
        )

    public fun pack(fields: Map<String, String>, proofs: Map<String, String>): ByteArray =
        canonical(proofs + ("record" to Base64Url.encode(canonical(fields))))

    public fun join(
        plaintext: ByteArray, invitation: Map<String, String>, approvedResident: String, approvedDwelling: String,
        approvalDigest: String, now: Long,
    ): Map<String, String>? {
        if (seconds(invitation.getValue("expires"))?.let { it > now } != true) return null
        val packet = decode(plaintext) ?: return null
        if (packet.keys != setOf("record", "residentJws", "writerJws")) return null
        val request = unpack(packet) ?: return null
        if (request.keys != joinFields || request["typ"] != JOIN ||
            request["invitationDigest"] != CanonicalDigest.sha256Hex(canonical(invitation)) ||
            !id.matches(request.getValue("request")) || !id.matches(request.getValue("keyId")) ||
            !key.matches(request.getValue("replyKey")) || request["replyKey"] == invitation["requestKey"] ||
            !CommunityEnvelopes.acceptsRecipient(hex(request.getValue("replyKey"))) ||
            request["resident"] != approvedResident || request["dwelling"] != approvedDwelling ||
            request["approvalDigest"] != approvalDigest || !key.matches(approvalDigest)
        ) return null
        val resident = request.getValue("resident")
        val writer = request.getValue("writer")
        return request.takeIf {
            writer !in setOf(resident, invitation["issuer"], invitation["service"]) &&
                verifies(it, packet["residentJws"], resident) && verifies(it, packet["writerJws"], writer)
        }
    }

    public fun registration(record: ByteArray): Map<String, String>? = decode(record)?.takeIf {
        it.keys == registrationFields && it["typ"] == REGISTRATION && building.matches(it.getValue("building")) &&
            id.matches(it.getValue("route")) && id.matches(it.getValue("keyId")) &&
            DidKey.decodeOrNull(it.getValue("writer")) != null && seconds(it.getValue("expires")) != null
    }

    public fun grant(
        plaintext: ByteArray, invitation: Map<String, String>, join: Map<String, String>, now: Long,
    ): Map<String, String>? {
        val packet = decode(plaintext) ?: return null
        if (packet.keys != setOf("record", "issuerJws", "requestDigest")) return null
        val grant = unpack(packet) ?: return null
        val digest = CanonicalDigest.sha256Hex(canonical(join))
        val fields = registrationFields + setOf("requestDigest", "grantExpires")
        val versionMatches = when (grant["typ"]) {
            GRANT -> grant.keys == fields
            GRANT_WITH_READER -> grant.keys == fields + "readToken" && key.matches(grant.getValue("readToken"))
            else -> false
        }
        if (!versionMatches ||
            packet["requestDigest"] != digest || grant["requestDigest"] != digest ||
            join["invitationDigest"] != CanonicalDigest.sha256Hex(canonical(invitation)) ||
            listOf("building", "origin", "service").any { grant[it] != invitation[it] } ||
            listOf("keyId", "writer").any { grant[it] != join[it] } ||
            !id.matches(grant.getValue("route")) || grant["route"] == invitation["pending"] ||
            seconds(grant.getValue("expires")) == null ||
            seconds(grant.getValue("grantExpires"))?.let { it > now && it <= now + 7 * 86_400 } != true
        ) return null
        return grant.takeIf { verifies(it, packet["issuerJws"], invitation.getValue("issuer")) }
    }

    private fun unpack(packet: Map<String, String>): Map<String, String>? {
        val encoded = packet["record"] ?: return null
        val bytes = Base64Url.decodeOrNull(encoded) ?: return null
        return if (Base64Url.encode(bytes) == encoded) decode(bytes) else null
    }

    private fun seconds(value: String): Long? = value.takeIf(epoch::matches)?.toLongOrNull()

    private fun payload(fields: Map<String, String>): SignedValue.Obj =
        SignedValue.Obj(fields.mapValues { SignedValue.Text(it.value) })

    private fun hex(value: String): ByteArray = value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
