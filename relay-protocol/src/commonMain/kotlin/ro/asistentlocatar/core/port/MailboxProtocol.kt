package ro.asistentlocatar.core.port

/**
 * The wire contract between a publisher and the middle, defined once.
 *
 * These were two definitions before, in two modules that never compile together,
 * and they disagreed: the relay sent [CUSTODY_HEADER] while the app's only
 * production transport demanded `X-Lazi-Receipt` and sent no operation id at all,
 * so every publish from a real phone would have been refused with 400. Both sides'
 * tests passed throughout, because each stubbed the other into agreeing.
 *
 * A shared constant is not tidiness here. It is the only structural reason the two
 * halves cannot drift again, since nothing else in this repository builds them
 * together or exercises one against the other.
 */
public object MailboxProtocol {

    /** The sender's own name for a message. Absent, the relay has nothing to deduplicate on and refuses. */
    public const val OPERATION_HEADER: String = "X-Lazi-Operation"

    /** The relay's signed custody assertion, as a detached JWS. */
    public const val CUSTODY_HEADER: String = "X-Lazi-Custody"

    /** When the relay will drop the entry, as epoch seconds. */
    public const val EXPIRES_HEADER: String = "X-Lazi-Expires"

    /** A blind admission token: the message and its unblinded signature. */
    public const val ADMISSION_HEADER: String = "X-Lazi-Admission"

    /** Why an admission token was refused. A name, not a body. */
    public const val REFUSAL_HEADER: String = "X-Lazi-Refusal"

    /** A mailbox id is thirty-two hex characters; an operation id is a short, safe name. */
    public val MAILBOX_ID: Regex = Regex("[0-9a-f]{32}")
    public val OPERATION_ID: Regex = Regex("[A-Za-z0-9_-]{1,128}")
}
