package com.thesis.geckowifi.sim.record

import com.thesis.geckowifi.data.model.VerificationState
import com.thesis.geckowifi.sim.map.MapBehaviour
import com.thesis.geckowifi.sim.map.SimMapServer
import com.thesis.geckowifi.sim.net.VirtualNetwork
import com.thesis.geckowifi.sim.wifi.SimWifi
import com.thesis.geckowifi.ui.CheckDetail
import com.thesis.geckowifi.verification.LookupStatus
import java.util.concurrent.CopyOnWriteArrayList

/**
 * What happened in a scenario, one [Episode] per user action or world event:
 * the checks the app published, every connection per route, every map answer
 * and how it was served, the app's joins, and what the app showed afterwards.
 * The invariants and the scenario assertions read this.
 */
class Recorder(private val enterpriseLog: com.thesis.geckowifi.sim.enterprise.EnterpriseLog? = null) {

    /** What the app shows after an episode. */
    data class AppState(
        val current: CheckDetail?,
        val pendingWarning: String?,
        val pendingNotice: String?,
        val certLookup: LookupStatus?,
        /** The saved map answer, if any. */
        val saved: Saved?,
        /** Set while the list shows the saved answer instead of a live one. */
        val registrationsSavedAt: Long?,
        val registeredHere: List<String>
    )

    /** A saved map answer: when fetched, when last known current, and the circle it covers. */
    data class Saved(val fetchedAt: Long, val currentAt: Long, val lat: Double, val lng: Double, val radiusMeters: Int)

    data class Episode(
        val index: Int,
        val name: String,
        /** Simulated time at the end of the episode. */
        val at: Long,
        /** Checks published during the episode, oldest first. */
        val checks: List<CheckDetail>,
        val traffic: List<VirtualNetwork.Connection>,
        val mapAnswers: List<SimMapServer.Served>,
        val joins: List<SimWifi.Join>,
        val after: AppState,
        /** Onboarding sessions, profiles handed to the platform, passwords sent or withheld. */
        val enterprise: List<com.thesis.geckowifi.sim.enterprise.EnterpriseLog.Event> = emptyList()
    ) {
        val conflicts: List<CheckDetail> get() = checks.filter { it.result.state == VerificationState.CONFLICT }

        override fun toString(): String = buildString {
            append("#$index $name: ")
            append(checks.joinToString {
                "${it.ssid}/${it.bssid} ${it.result.state} (${it.result.reason})" +
                    (it.result.savedAt?.let { at -> " [saved answer from $at, check at ${it.lat}, ${it.lng} r ${it.radiusMeters} m]" } ?: "")
            }.ifEmpty { "no check" })
            append("; ${traffic.size} connections, ${mapAnswers.size} map answers")
            mapAnswers.map { it.behaviour }.filter { it != MapBehaviour.Honest }.distinct().takeIf { it.isNotEmpty() }?.let { append(" $it") }
            after.saved?.let { append("; saved answer: ${it.radiusMeters} m, fetched at ${it.fetchedAt}") }
            enterprise.forEach { append("\n    $it") }
        }
    }

    val episodes: MutableList<Episode> = CopyOnWriteArrayList()

    /** Where the logs stood when an episode began. */
    class Mark internal constructor(val traffic: Int, val served: Int, val joins: Int, val checks: Int, val enterprise: Int)

    fun mark(net: VirtualNetwork, map: SimMapServer, wifi: SimWifi, checks: Int) =
        Mark(net.traffic.size, map.served.size, wifi.joins.size, checks, enterpriseLog?.events?.size ?: 0)

    fun close(
        name: String, mark: Mark, at: Long,
        net: VirtualNetwork, map: SimMapServer, wifi: SimWifi,
        checksNewestFirst: List<CheckDetail>, after: AppState
    ): Episode = Episode(
        index = episodes.size,
        name = name,
        at = at,
        // After a restart the list is what the store restored: nothing new was published.
        checks = checksNewestFirst.take((checksNewestFirst.size - mark.checks).coerceAtLeast(0)).reversed(),
        traffic = net.traffic.drop(mark.traffic),
        mapAnswers = map.served.drop(mark.served),
        joins = wifi.joins.drop(mark.joins),
        after = after,
        enterprise = enterpriseLog?.events?.drop(mark.enterprise).orEmpty()
    ).also { episodes += it }

    fun summary(): String = episodes.joinToString("\n")
}
