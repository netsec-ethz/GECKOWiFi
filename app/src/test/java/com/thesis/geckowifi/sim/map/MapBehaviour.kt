package com.thesis.geckowifi.sim.map

/**
 * How the fake map server deviates from an honest answer: failures and
 * attacks the app must handle. Each is applied to an otherwise honest answer.
 * The ones about the location tree only change `/v1/query` answers, the
 * `Named*` ones only `/v1/named` answers; the rest apply to every endpoint.
 */
sealed interface MapBehaviour {
    /** A correct, current answer. */
    data object Honest : MapBehaviour

    // ---- transport (any endpoint) ----

    /** The connection drops before an answer. */
    data object Unreachable : MapBehaviour

    /** An error status, e.g. 500, or 404 for a server without realm records. */
    data class Http(val code: Int) : MapBehaviour

    /** A body that isn't protobuf. */
    data object Malformed : MapBehaviour

    /** A body one byte over the client's limit for the endpoint. */
    data object Oversized : MapBehaviour

    /** The honest answer, after [millis] (real time). */
    data class Slow(val millis: Long) : MapBehaviour

    // ---- map head and log (any endpoint) ----

    /** Everything signed with a key that isn't the map server's. */
    data object WrongKey : MapBehaviour

    /** A map head of version 2 (no named root), validly signed. */
    data object WrongVersion : MapBehaviour

    /** A consistency head whose signature isn't the map server's. */
    data object BrokenConsistency : MapBehaviour

    /** An older release, validly signed and in the log: a replay. */
    data class Replay(val release: Int) : MapBehaviour

    // ---- location tree (/v1/query) ----

    /** An entry added to the root node after signing. */
    data object TamperedTree : MapBehaviour

    /** The bodies of the certificates with [certificateId] left out; null = all bodies. */
    data class WithholdCertificate(val certificateId: String? = null) : MapBehaviour

    /** A certificate body that the tree doesn't list. */
    data class ExtraCertificate(val certificate: ByteArray) : MapBehaviour

    /** A tree, validly signed, that lists the certificates under a type they don't have. */
    data object RelabelTypes : MapBehaviour

    /** A required node left out, its hash given in the parent instead: an incomplete answer. */
    data object HideNode : MapBehaviour

    /** A node sent twice. */
    data object DuplicateNode : MapBehaviour

    // ---- named tree (/v1/named) ----

    /** A record of another name added to the answer. */
    data object NamedWrongRecord : MapBehaviour

    /** One of the name's records left out. */
    data object NamedDropRecord : MapBehaviour

    /** "No records" for a name that has some. */
    data object NamedFakeAbsence : MapBehaviour
}
