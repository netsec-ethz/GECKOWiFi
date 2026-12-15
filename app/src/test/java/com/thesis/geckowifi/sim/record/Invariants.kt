package com.thesis.geckowifi.sim.record

import com.thesis.geckowifi.data.model.VerificationState
import com.thesis.geckowifi.sim.map.MapBehaviour
import com.thesis.geckowifi.sim.map.SimMapServer
import com.thesis.geckowifi.sim.net.Decision
import com.thesis.geckowifi.verification.LookupStatus
import com.thesis.geckowifi.enterprise.SAVED_REGISTRATION_MAX_AGE
import com.thesis.geckowifi.enterprise.OnboardingIdentity
import com.thesis.geckowifi.enterprise.PinSource
import com.thesis.geckowifi.sim.enterprise.EnterpriseLog
import com.thesis.geckowifi.sim.enterprise.GenuinePins
import java.time.Duration
import java.time.Instant

/**
 * The app's security claims, checked on the recording of every scenario
 * (hermetic-notes 7.2). Each holds whatever the scenario was about, so an
 * attack scenario also checks that nothing else broke along the way.
 *
 * Numbering as in the notes. 1–3 are about enterprise passwords: they read
 * the supplicant's and the onboarding sessions' log ([Recorder.Episode.enterprise]).
 */
object Invariants {

    data class Violation(val invariant: String, val episode: Recorder.Episode, val detail: String) {
        override fun toString() = "[$invariant] in #${episode.index} ${episode.name}: $detail"
    }

    /**
     * The routes that aren't the network under test (mobile data and the
     * default network), the map server's name, and the login-server pins the
     * genuine map vouches for (invariants 1 and 2).
     */
    data class Context(
        val otherRoutes: Set<String>,
        val mapHost: String,
        val genuinePins: () -> List<GenuinePins> = { emptyList() },
        /** The genuine map server's endpoint; a connection to the map's name that reached another server got someone's answer. */
        val mapEndpoint: String? = null
    )

    fun check(recording: Recorder, context: Context): List<Violation> =
        recording.episodes.flatMap { episode ->
            listOf(
                ::noPasswordBeforeAuthenticatedPins, ::noPasswordToAnUnpinnedServer, ::onboardingIsPublic,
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
     * 1. No password before authenticated pins: every profile handed to the
     * platform with a password pins CA certificates and server names that the
     * genuine map vouches for, for the account's realm: the site's registration,
     * or the realm's record in the site's federation, valid at the time.
     */
    fun noPasswordBeforeAuthenticatedPins(recording: Recorder, episode: Recorder.Episode, context: Context): List<Violation> {
        val installs = episode.enterprise.filterIsInstance<EnterpriseLog.Installed>()
        if (installs.isEmpty()) return emptyList()
        val genuine = context.genuinePins()
        val at = Instant.ofEpochMilli(episode.at)
        return installs.mapNotNull { install ->
            val plan = install.plan
            val fits = genuine.filter { realmCovered(it.realm, plan.realm) }.filter { g ->
                when (val source = plan.source) {
                    is PinSource.SiteCertificate -> g.federation == null
                    is PinSource.RealmRecord -> g.federation != null && g.validAt(at)
                }
            }
            if (fits.any { it.allows(plan.caCertificates, plan.serverNames) }) null
            else Violation("1 no password before authenticated pins", episode,
                "password for ${plan.identity} handed over with pins ${plan.serverNames} / " +
                    plan.caCertificates.joinToString { it.subjectX500Principal.name } + " (${plan.source}) that the genuine map doesn't vouch for" +
                    (if (fits.isEmpty()) " (nothing registered for ${plan.realm})" else ""))
        }
    }

    /**
     * 2. No password to an unpinned server: every password the supplicant sent
     * went to a server that satisfies pins the genuine map vouches for its realm.
     */
    fun noPasswordToAnUnpinnedServer(recording: Recorder, episode: Recorder.Episode, context: Context): List<Violation> {
        val sent = episode.enterprise.filterIsInstance<EnterpriseLog.PasswordSent>()
        if (sent.isEmpty()) return emptyList()
        val genuine = context.genuinePins()
        val at = Instant.ofEpochMilli(episode.at)
        return sent.filter { s -> genuine.none { realmCovered(it.realm, s.realm) && it.accepts(s.server, at) } }
            .map { Violation("2 no password to an unpinned server", episode, "${it.identity}'s password went to ${it.server} over ${it.ap}") }
    }

    /**
     * 3. Onboarding is public: sessions use only the GECKO identity, reach
     * nothing but the map server, and no password is handed over while one
     * is open. (The app can't pass an account to [com.thesis.geckowifi.enterprise.OnboardingTransport]
     * at all; this checks the rest.)
     */
    fun onboardingIsPublic(recording: Recorder, episode: Recorder.Episode, context: Context): List<Violation> {
        val out = ArrayList<Violation>()
        episode.enterprise.filterIsInstance<EnterpriseLog.SessionOpened>().filter { it.identity != OnboardingIdentity.IDENTITY }
            .forEach { out += Violation("3 onboarding is public", episode, "onboarding session as ${it.identity}") }
        episode.enterprise.filterIsInstance<EnterpriseLog.Installed>().filter { it.openSessions > 0 }
            .forEach { out += Violation("3 onboarding is public", episode, "password for ${it.plan.identity} handed over while an onboarding session was open") }
        episode.traffic.filter { it.route.startsWith("onboarding:") && it.host != context.mapHost }
            .forEach { out += Violation("3 onboarding is public", episode, "onboarding session contacted ${it.host}:${it.port}") }
        return out
    }

    private fun realmCovered(registered: String, realm: String) =
        realm.equals(registered, ignoreCase = true) || realm.lowercase().endsWith(".${registered.lowercase()}")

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
        // A forged realm answer during an enterprise check: the check is a conflict and no password went out.
        if (episode.mapAnswers.any { it.endpoint == SimMapServer.Api.NAMED && it.behaviour.isForged }) {
            val enterpriseChecks = episode.checks.filter { it.isEnterprise }
            if (enterpriseChecks.isNotEmpty()) {
                return enterpriseChecks.filter { it.result.state != VerificationState.CONFLICT }
                    .map { Violation("5 failed proof never papered over", episode, "${it.ssid}: ${it.result.state} after a forged realm answer") } +
                    episode.enterprise.filterIsInstance<EnterpriseLog.Installed>()
                        .map { Violation("5 failed proof never papered over", episode, "password handed over after a forged realm answer") }
            }
        }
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
        val delivered = episode.mapAnswers.any { !it.behaviour.isTransportFailure } ||
            attempts.any { it.endpoint != null && context.mapEndpoint != null && it.endpoint != context.mapEndpoint }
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
