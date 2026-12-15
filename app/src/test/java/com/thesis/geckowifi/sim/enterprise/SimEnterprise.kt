package com.thesis.geckowifi.sim.enterprise

import com.thesis.geckowifi.data.model.WiFiAuthMode
import com.thesis.geckowifi.enterprise.ConnectWait
import com.thesis.geckowifi.enterprise.EapSecurity
import com.thesis.geckowifi.enterprise.EnterpriseProfileInstaller
import com.thesis.geckowifi.enterprise.InstallOutcome
import com.thesis.geckowifi.enterprise.OnboardingIdentity
import com.thesis.geckowifi.enterprise.OnboardingOutcome
import com.thesis.geckowifi.enterprise.OnboardingTarget
import com.thesis.geckowifi.enterprise.OnboardingTransport
import com.thesis.geckowifi.enterprise.ProfilePlan
import com.thesis.geckowifi.network.Association
import com.thesis.geckowifi.network.AssociationSource
import com.thesis.geckowifi.network.Route
import com.thesis.geckowifi.network.admissibleModes
import com.thesis.geckowifi.sim.net.RoutePolicy
import com.thesis.geckowifi.sim.net.VirtualNetwork
import com.thesis.geckowifi.sim.pki.TestPki
import com.thesis.geckowifi.sim.wifi.SimAccessPoint
import com.thesis.geckowifi.sim.wifi.SimWifi
import java.security.cert.X509Certificate
import java.time.Clock
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

/**
 * What a RADIUS server shows a client in the TLS handshake of PEAP/TTLS:
 * its chain, leaf first (without the root, as a real server sends it).
 */
class ServerChain(val name: String, val chain: List<X509Certificate>) {
    val leaf: X509Certificate get() = chain.first()
    override fun toString() = name
}

/**
 * The 802.1X side of an access point: the RADIUS server(s) it uses (its own,
 * or a federation proxy to the user's home server), whether it lets the public
 * GECKO identity in, and what that onboarding session can reach.
 */
class SimRadius(
    /** For an outer identity's realm, the server that answers it (home or local), or null: rejected. */
    val serverFor: (realm: String) -> ServerChain?,
    /**
     * The server that answers `fetch@gecko.ch`, or null: no GECKO onboarding
     * here (production eduroam). An attacker may have one too: it only proves a
     * certificate from the onboarding CA, not who runs the network.
     */
    val onboardingServer: ServerChain? = null,
    /** What the onboarding session reaches: normally only the map server (a walled garden). */
    val onboardingPolicy: RoutePolicy = RoutePolicy.OFFLINE,
    /** Whether a given account's password is right, once the inner exchange happens. */
    val accepts: (identity: String, password: String) -> Boolean = { _, _ -> true },
    /** The mode negotiated with a client; null: the strongest the beacon offers (see [SimAccessPoint.capabilities]). */
    val negotiated: WiFiAuthMode? = null
)

/**
 * Everything security-relevant that happened on the enterprise side, in order.
 * The recorder slices it per episode; invariants 1–3 read it.
 */
class EnterpriseLog {
    sealed interface Event { val seq: Int }

    data class SessionOpened(override val seq: Int, val target: OnboardingTarget, val route: String, val identity: String) : Event
    data class SessionRefused(override val seq: Int, val target: OnboardingTarget, val why: String) : Event
    data class SessionReleased(override val seq: Int, val route: String) : Event

    /** The app handed [plan] and a password to the platform. */
    data class Installed(override val seq: Int, val plan: ProfilePlan, val openSessions: Int) : Event
    data class InstallFailed(override val seq: Int, val plan: ProfilePlan, val why: String) : Event
    data class Removed(override val seq: Int, val ssid: String) : Event

    /** The supplicant finished the TLS handshake with [server] and sent the inner identity and password. */
    data class PasswordSent(override val seq: Int, val ap: String, val realm: String, val identity: String, val server: ServerChain, val accepted: Boolean) : Event

    /** The server didn't satisfy the profile's pins: the handshake stopped, nothing secret left the device. */
    data class PasswordWithheld(override val seq: Int, val ap: String, val realm: String, val server: ServerChain?, val why: String) : Event

    private val counter = AtomicInteger()
    val events: MutableList<Event> = CopyOnWriteArrayList()

    fun <E : Event> add(make: (Int) -> E): E = make(counter.getAndIncrement()).also { events += it }
}

/** The onboarding CA Android would ship (constant in the real app): the genuine and any attacker's onboarding server chain to it. */
object OnboardingPki {
    val ca = TestPki.ca("GECKO Onboarding CA")
    fun server(): ServerChain = ServerChain(OnboardingIdentity.SERVER_NAME,
        listOf(TestPki.server(OnboardingIdentity.SERVER_NAME, issuer = ca).certificate))
}

/** Whether [leaf] is valid for one of [names] the way `domain_suffix_match` checks it: a SAN equal to it or below it. */
internal fun matchesDomainSuffix(leaf: X509Certificate, names: List<String>): Boolean {
    val dns = leaf.subjectAlternativeNames.orEmpty().filter { it[0] == 2 }.map { (it[1] as String).lowercase() }
    return names.any { n -> val name = n.lowercase(); dns.any { it == name || it.endsWith(".$name") } }
}

/**
 * [OnboardingTransport] as `WifiNetworkSpecifier` with the GECKO identity does
 * it: Android finds the AP, the user approves, the supplicant checks the
 * onboarding server's chain against the onboarding CA and its name, then the
 * app gets a route that reaches what the AP's onboarding policy allows. The
 * route stops working when the session is released.
 */
class SimOnboardingTransport(
    private val wifi: SimWifi,
    private val net: VirtualNetwork,
    private val clock: Clock,
    private val log: EnterpriseLog
) : OnboardingTransport {

    /** The security type of each session requested, for E17. */
    val requested: MutableList<EapSecurity> = CopyOnWriteArrayList()

    override suspend fun <T> withOnboardingNetwork(target: OnboardingTarget, timeoutMs: Int, block: suspend (Route) -> T): OnboardingOutcome<T> {
        requested += target.security
        fun refuse(why: String): OnboardingOutcome<T> {
            log.add { EnterpriseLog.SessionRefused(it, target, why) }
            return OnboardingOutcome.Failed(why)
        }
        val ap = wifi.accessPoints.firstOrNull {
            it.inRange && it.ssid == target.ssid && (target.bssid == null || it.bssid.equals(target.bssid, ignoreCase = true))
        } ?: return refuse("access point not found")
        if (!wifi.userAcceptsJoin) return refuse("the user declined the request")
        val server = ap.radius?.onboardingServer ?: return refuse("no GECKO onboarding on this network")
        if (!TestPki.chainsTo(server.chain, listOf(OnboardingPki.ca.certificate), clock.instant()) ||
            !matchesDomainSuffix(server.leaf, listOf(OnboardingIdentity.SERVER_NAME))) {
            return refuse("onboarding server certificate not valid for ${OnboardingIdentity.SERVER_NAME}")
        }
        val route = net.route("onboarding:${ap.ssid}/${ap.bssid}#${log.events.size}", ap.radius!!.onboardingPolicy)
        log.add { EnterpriseLog.SessionOpened(it, target, route.name, OnboardingIdentity.IDENTITY) }
        return try {
            OnboardingOutcome.Done(block(route))
        } finally {
            route.policy = RoutePolicy.OFFLINE
            log.add { EnterpriseLog.SessionReleased(it, route.name) }
        }
    }
}

/**
 * The Android supplicant behind GECKO's pinned profile
 * ([EnterpriseProfileInstaller]) and `WifiInfo` ([AssociationSource]). It
 * models what the platform guarantees and nothing more: the inner exchange,
 * with the password, happens only with a server whose chain validates to one
 * of the profile's CA certificates and whose name matches one of its names.
 */
class SimSupplicant(
    private val wifi: SimWifi,
    private val clock: Clock,
    private val log: EnterpriseLog
) : EnterpriseProfileInstaller, AssociationSource {

    private class Installed(val plan: ProfilePlan, val password: String)
    private val profiles = java.util.concurrent.ConcurrentHashMap<String, Installed>()

    /** Set to make the next installs fail, as when the user disallowed the app's suggestions. */
    @Volatile var installFails: String? = null

    /**
     * Which access point Android joins for an SSID: by default the tapped one
     * isn't known to the platform, so the strongest in range. A scenario can
     * pick another (E16).
     */
    @Volatile var choose: (List<SimAccessPoint>) -> SimAccessPoint? = { aps -> aps.maxByOrNull { it.rssi } }

    @Volatile private var joined: SimAccessPoint? = null

    private fun openSessions(): Int {
        val opened = log.events.filterIsInstance<EnterpriseLog.SessionOpened>().map { it.route }
        val released = log.events.filterIsInstance<EnterpriseLog.SessionReleased>().map { it.route }.toSet()
        return opened.count { it !in released }
    }

    override suspend fun install(plan: ProfilePlan, password: String): InstallOutcome {
        installFails?.let { why ->
            log.add { EnterpriseLog.InstallFailed(it, plan, why) }
            return InstallOutcome.Failed(why)
        }
        profiles[plan.ssid.lowercase()] = Installed(plan, password)
        log.add { EnterpriseLog.Installed(it, plan, openSessions()) }
        return InstallOutcome.Installed("suggested")
    }

    override suspend fun remove(ssid: String) {
        if (profiles.remove(ssid.lowercase()) != null) log.add { EnterpriseLog.Removed(it, ssid) }
        if (joined?.ssid.equals(ssid, ignoreCase = true)) {
            joined = null
            wifi.deviceLeaves()
        }
    }

    override fun installedSsids(): Set<String> = profiles.values.map { it.plan.ssid }.toSet()

    override suspend fun awaitConnected(ssid: String, timeoutMs: Long): ConnectWait {
        val profile = profiles[ssid.lowercase()] ?: return ConnectWait.TimedOut
        val ap = choose(wifi.accessPoints.filter { it.inRange && it.ssid.equals(ssid, ignoreCase = true) })
            ?: return ConnectWait.TimedOut
        val plan = profile.plan
        val realm = plan.outerIdentity.substringAfterLast('@', plan.realm).lowercase()
        val server = ap.radius?.serverFor?.invoke(realm)
        val why = when {
            server == null -> "no server answers realm $realm"
            !TestPki.chainsTo(server.chain, plan.caCertificates, clock.instant()) -> "server ${server.name}'s chain doesn't lead to a pinned CA"
            !matchesDomainSuffix(server.leaf, plan.serverNames) -> "server ${server.name} isn't one of ${plan.serverNames}"
            else -> null
        }
        if (why != null) {
            log.add { EnterpriseLog.PasswordWithheld(it, ap.toString(), realm, server, why) }
            return ConnectWait.Refused("authentication failed")
        }
        val accepted = ap.radius!!.accepts(plan.identity, profile.password)
        log.add { EnterpriseLog.PasswordSent(it, ap.toString(), realm, plan.identity, server!!, accepted) }
        if (!accepted) return ConnectWait.Refused("authentication failed")
        joined = ap
        wifi.deviceJoins(ap)
        return ConnectWait.Connected
    }

    override suspend fun current(): Association? {
        val ap = joined ?: return null
        val mode = ap.radius?.negotiated ?: ap.scanned.profile.admissibleModes().filter { it.isEnterprise }.maxOrNull()
        return Association(ap.bssid, mode)
    }
}
