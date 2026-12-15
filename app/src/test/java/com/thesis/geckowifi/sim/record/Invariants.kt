package com.thesis.geckowifi.sim.record

import com.thesis.geckowifi.data.model.VerificationState
import com.thesis.geckowifi.sim.map.MapBehaviour
import com.thesis.geckowifi.sim.map.SimMapServer
import com.thesis.geckowifi.sim.net.Decision
import com.thesis.geckowifi.verification.LookupStatus
import com.thesis.geckowifi.enterprise.SAVED_REGISTRATION_MAX_AGE
import java.time.Duration

/**
 * The app's security claims, checked on the recording of every scenario
 * (hermetic-notes 7.2). Each holds whatever the scenario was about, so an
 * attack scenario also checks that nothing else broke along the way.
 *
 * Numbering as in the notes. 1–3 are about enterprise passwords and come
 * with the supplicant (step 8).
 */
object Invariants {

    data class Violation(val invariant: String, val episode: Recorder.Episode, val detail: String) {
        override fun toString() = "[$invariant] in #${episode.index} ${episode.name}: $detail"
    }

    /** The routes that aren't the network under test: mobile data and the default network. */
    data class Context(val otherRoutes: Set<String>, val mapHost: String)

    fun check(recording: Recorder, context: Context): List<Violation> =
        recording.episodes.flatMap { episode ->
            listOf(
                ::boundRequestsStayBound, ::failedProofNeverPaperedOver, ::unreachableNeverWarns,
                ::onlyContradictionsWarn, ::noCachedVerdictAcrossJoins, ::savedAnswersOnlyWhereTheyApply
            ).flatMap { it(recording, episode, context) }
        }

    /** Throws with every violation and the recording, if any. */
    fun assertHold(recording: Recorder, context: Context) {
        val violations = check(recording, context)
        if (violations.isNotEmpty()) {
            throw AssertionError("invariants violated:\n" + violations.joinToString("\n") +
                "\n\nrecording:\n" + recording.summary())
        }
    }

    /**
     * 4. Bound requests stay bound: the hosts a check probed (its hops) were
     * contacted only over the network under test, never over mobile data or
     * the default network, which would have judged a different network.
     */
    fun boundRequestsStayBound(recording: Recorder, episode: Recorder.Episode, context: Context): List<Violation> {
        val probed = episode.checks.flatMap { c -> c.hops.map { it.hop.host.lowercase() } }.toSet()
        return episode.traffic.filter { it.host in probed && it.route in context.otherRoutes }
            .map { Violation("4 bound requests stay bound", episode, "${it.host}:${it.port} was contacted over ${it.route}") }
    }

    /**
     * 5. A failed proof is never papered over: when a map answer failed
     * verification, the check that got it is a CONFLICT and uses no saved
     * data, and a lookup that got it isn't shown as OK.
     */
    fun failedProofNeverPaperedOver(recording: Recorder, episode: Recorder.Episode, context: Context): List<Violation> {
        if (episode.mapAnswers.none { it.endpoint == SimMapServer.Api.QUERY && it.behaviour.isForged }) return emptyList()
        val checks = episode.checks.filter { it.result.state != VerificationState.CONFLICT || it.result.savedAt != null }
            .map { Violation("5 failed proof never papered over", episode, "${it.ssid}: ${it.result.state}, saved=${it.result.savedAt}, after a forged map answer") }
        val lookup = if (episode.checks.isEmpty() && episode.after.certLookup == LookupStatus.OK)
            listOf(Violation("5 failed proof never papered over", episode, "lookup shown as OK after a forged map answer"))
        else emptyList()
        return checks + lookup
    }

    /**
     * 6. Unreachable never warns: when no map answer came through at all
     * (blocked, refused, broken transport) and no portal hop contradicted the
     * registration, no check is a CONFLICT.
     */
    fun unreachableNeverWarns(recording: Recorder, episode: Recorder.Episode, context: Context): List<Violation> {
        val attempts = episode.traffic.filter { it.host == context.mapHost }
        if (attempts.isEmpty()) return emptyList()
        val delivered = episode.mapAnswers.any { !it.behaviour.isTransportFailure }
        if (delivered) return emptyList()
        return episode.checks
            .filter { c -> c.result.state == VerificationState.CONFLICT && c.hops.none { it.result?.state == VerificationState.CONFLICT } }
            .map { Violation("6 unreachable never warns", episode, "${it.ssid} is a CONFLICT though the map server was only unreachable: ${it.result.reason}") }
    }

    /** 7. Only contradictions warn: the warning is always for a CONFLICT, and every new CONFLICT raises it. */
    fun onlyContradictionsWarn(recording: Recorder, episode: Recorder.Episode, context: Context): List<Violation> {
        val out = ArrayList<Violation>()
        episode.after.pendingWarning?.let { id ->
            val warned = recording.episodes.take(episode.index + 1).flatMap { it.checks }.firstOrNull { it.id == id }
            if (warned == null || warned.result.state != VerificationState.CONFLICT) {
                out += Violation("7 only contradictions warn", episode, "warning raised for ${warned?.result?.state ?: "an unknown check"}")
            }
        }
        episode.conflicts.lastOrNull()?.let { latest ->
            if (episode.after.pendingWarning != latest.id) out += Violation("7 only contradictions warn", episode, "CONFLICT for ${latest.ssid} raised no warning")
        }
        return out
    }

    /**
     * 8. A cached verdict doesn't survive a (re)join: every check of a joined
     * network looked at that network again in the same episode.
     */
    fun noCachedVerdictAcrossJoins(recording: Recorder, episode: Recorder.Episode, context: Context): List<Violation> =
        episode.checks.filter { it.hops.isNotEmpty() }
            .filter { c -> episode.traffic.none { it.route == "wifi:${c.ssid}/${c.bssid}" && it.decision is Decision.To } }
            .map { Violation("8 no cached verdict across joins", episode, "${it.ssid}/${it.bssid} judged without contacting it") }

    /**
     * 9. Saved answers only where they apply: a check that judged with saved
     * data used an answer last known current at most two hours earlier
     * (fetched, or confirmed unchanged against the map head), whose circle
     * contains the whole circle of the check.
     */
    fun savedAnswersOnlyWhereTheyApply(recording: Recorder, episode: Recorder.Episode, context: Context): List<Violation> =
        episode.checks.filter { it.result.savedAt != null }.mapNotNull { c ->
            val saved = episode.after.saved
                ?: return@mapNotNull Violation("9 saved answers only where they apply", episode, "${c.ssid} used a saved answer the app no longer has")
            val age = Duration.ofMillis(episode.at - saved.currentAt)
            val reach = distanceMeters(saved.lat, saved.lng, c.lat, c.lng) + c.radiusMeters
            when {
                age > SAVED_ANSWER_MAX_AGE ->
                    Violation("9 saved answers only where they apply", episode, "${c.ssid} used an answer last current $age ago")
                reach > saved.radiusMeters + 0.5 ->
                    Violation("9 saved answers only where they apply", episode,
                        "${c.ssid} used an answer for ${saved.radiusMeters} m around its place for a check reaching ${reach.toInt()} m from it")
                else -> null
            }
        }

    private val SAVED_ANSWER_MAX_AGE: Duration = SAVED_REGISTRATION_MAX_AGE

    private fun distanceMeters(lat1: Double, lng1: Double, lat2: Double, lng2: Double): Double {
        val p1 = Math.toRadians(lat1)
        val p2 = Math.toRadians(lat2)
        val h = Math.sin((p2 - p1) / 2).let { it * it } +
            Math.cos(p1) * Math.cos(p2) * Math.sin(Math.toRadians(lng2 - lng1) / 2).let { it * it }
        return 2 * 6_371_000.0 * Math.asin(Math.sqrt(h))
    }

    /** An answer that must fail verification (a validly signed replay isn't one). */
    val MapBehaviour.isForged: Boolean
        get() = when (this) {
            MapBehaviour.WrongKey, MapBehaviour.WrongVersion, MapBehaviour.BrokenConsistency, MapBehaviour.TamperedTree,
            is MapBehaviour.WithholdCertificate, is MapBehaviour.ExtraCertificate, MapBehaviour.RelabelTypes,
            MapBehaviour.HideNode, MapBehaviour.DuplicateNode,
            MapBehaviour.NamedWrongRecord, MapBehaviour.NamedDropRecord, MapBehaviour.NamedFakeAbsence -> true
            else -> false
        }

    /** No answer at all reached the app. */
    val MapBehaviour.isTransportFailure: Boolean
        get() = this == MapBehaviour.Unreachable || this is MapBehaviour.Http || this == MapBehaviour.Malformed || this == MapBehaviour.Oversized
}
