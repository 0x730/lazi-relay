package ro.asistentlocatar.node

import ro.asistentlocatar.artifacts.CustodyPayloads
import ro.asistentlocatar.core.comms.CustodyAssertion
import ro.asistentlocatar.core.comms.CustodyReceipt
import ro.asistentlocatar.signing.HouseholdKey
import ro.asistentlocatar.signing.Jcs

/**
 * The service's own name and signature on a claim it is making.
 *
 * The relay signs with an Ed25519 key exactly as every other party in this system
 * does, so a client verifies a custody assertion with the machinery it already
 * has rather than a second, service-shaped one.
 *
 * Ed25519 is deterministic, so re-signing an identical assertion produces
 * identical bytes. That is what lets a retry return the original assertion
 * without the store having to keep the signature — the fields are the record,
 * and the signature follows from them.
 */
public class CustodySigner(private val key: HouseholdKey) {
    public val serviceDid: String get() = key.did

    public fun sign(assertion: CustodyAssertion): CustodyReceipt {
        require(assertion.serviceDid == key.did) { "An assertion names the service that signs it" }
        val payload = CustodyPayloads.payloadOf(assertion)
        return CustodyReceipt(Jcs.canonicalize(payload), key.sign(payload))
    }
}
