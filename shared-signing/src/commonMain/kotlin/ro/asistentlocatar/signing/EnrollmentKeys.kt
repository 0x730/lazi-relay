package ro.asistentlocatar.signing

/**
 * The HPKE key material an enrollment needs, derived rather than stored.
 *
 * Two keypairs exist in a join: the administrator's, which requests are sealed
 * to, and the resident's reply key, which their grant comes back to. Neither is
 * generated and neither is kept. Both are functions of a household seed that is
 * already the one secret this app protects.
 *
 * What that buys, in order of how much it matters:
 *
 *  - **A restored phone can still open its grant.** The reply key is not in any
 *    backup because it does not need to be; the seed is, and the seed is enough.
 *  - **An administrator who reinstalls can still read requests**, without
 *    reissuing every invitation in the building.
 *  - Nothing new has to be protected at rest, so nothing new can leak from rest.
 *
 * These produce the 32-byte input keying material; deriving the X25519 keypair
 * from it is RFC 9180's `DeriveKeyPair` and belongs with the HPKE implementation,
 * not here.
 */
public object EnrollmentKeys {

    /** The administrator's key for one community. Requests are sealed to it. */
    public const val REQUEST_KEY_INFO: String = "lazi-request-v1"

    /** One resident's key for one request. Their grant is sealed to it. */
    public const val REPLY_KEY_INFO: String = "lazi-reply-v1"

    /** The community's own key. Every artifact published to it is sealed to this. */
    public const val COMMUNITY_KEY_INFO: String = "lazi-community-v1"

    /**
     * One member's inbox for one community.
     *
     * A reading is sealed to this, not to the community key, so the rest of the
     * building can see the frame and cannot open it. Stable for the device:
     * another member can be given the public half and send again later.
     */
    public const val INBOX_KEY_INFO: String = "lazi-inbox-v1"

    /** RFC 9180's ikm length for X25519. */
    public const val IKM_BYTES: Int = 32

    /**
     * The administrator's request key material for [communityId].
     *
     * Per community rather than per invitation: an administrator who reissues an
     * invitation should not invalidate requests already in flight, and a resident
     * holding last month's link should still be able to reach them.
     */
    public fun requestIkm(seed: ByteArray, communityId: String): ByteArray {
        require(communityId.isNotEmpty()) { "A request key needs a community" }
        return derive(seed, communityId, REQUEST_KEY_INFO)
    }

    /**
     * One resident's reply key material, for one request.
     *
     * Per request, so two attempts to join — a first that went unanswered and a
     * second after a reinstall — do not share a key, and a grant for one cannot
     * be opened by the other.
     */
    public fun replyIkm(seed: ByteArray, communityId: String, requestId: String): ByteArray {
        require(communityId.isNotEmpty()) { "A reply key needs a community" }
        require(requestId.isNotEmpty()) { "A reply key needs a request" }
        // The request id joins the info rather than the salt: the salt is the
        // community, exactly as everywhere else in this repository, and the info
        // is what separates purposes within it.
        return derive(seed, communityId, "$REPLY_KEY_INFO:$requestId")
    }

    /**
     * The community's shared key material for [communityId].
     *
     * **This one is different in kind from the other two, and the difference
     * matters.** A request key and a reply key are secrets of one person; this is
     * a secret of everybody in the building, handed to each new member inside
     * their sealed grant. It is derived here so that the administrator who minted
     * the community can always reproduce it — a reinstall, a restore from an old
     * archive — but a resident cannot derive it and must keep what they were
     * given, on the membership row inside their vault.
     *
     * Deriving it from the administrator's seed does not weaken the seed: HKDF
     * runs one way, and every member holding this learns nothing about the key
     * that signs as the administrator.
     */
    public fun communityIkm(seed: ByteArray, communityId: String): ByteArray {
        require(communityId.isNotEmpty()) { "A community key needs a community" }
        return derive(seed, communityId, COMMUNITY_KEY_INFO)
    }

    /**
     * This device's inbox key for [communityId].
     *
     * Other members seal a water reading to the public half. The community key
     * does not open it, and this key does not open the community's notices.
     */
    public fun inboxIkm(seed: ByteArray, communityId: String): ByteArray {
        require(communityId.isNotEmpty()) { "An inbox key needs a community" }
        return derive(seed, communityId, INBOX_KEY_INFO)
    }

    /**
     * The administrator's X25519 key for joins to one relay invitation (`relay-device-enrollment-v1`).
     * Derived per invitation, so a restored phone can still open what was sealed to it and nothing
     * extra is kept at rest.
     */
    public fun relayRequestIkm(seed: ByteArray, communityId: String, invitationId: String): ByteArray {
        require(communityId.isNotEmpty() && invitationId.isNotEmpty()) { "A relay request key needs a community and an invitation" }
        return derive(seed, communityId, "$RELAY_REQUEST_KEY_INFO:$invitationId")
    }

    /** The joining phone's X25519 key for the sealed relay grant of one join request. */
    public fun relayReplyIkm(seed: ByteArray, communityId: String, requestId: String): ByteArray {
        require(communityId.isNotEmpty() && requestId.isNotEmpty()) { "A relay reply key needs a community and a request" }
        return derive(seed, communityId, "$RELAY_REPLY_KEY_INFO:$requestId")
    }

    public const val RELAY_REQUEST_KEY_INFO: String = "lazi-relay-request-v1"
    public const val RELAY_REPLY_KEY_INFO: String = "lazi-relay-reply-v1"

    private fun derive(seed: ByteArray, communityId: String, info: String): ByteArray {
        require(seed.size == HouseholdKey.SEED_BYTES) {
            "A household seed is ${HouseholdKey.SEED_BYTES} bytes, got ${seed.size}"
        }
        return Hkdf.derive(
            seed = seed,
            salt = communityId.encodeToByteArray(),
            info = info.encodeToByteArray(),
            length = IKM_BYTES,
        )
    }
}
