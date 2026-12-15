package com.thesis.geckowifi.sim.world

import com.thesis.geckowifi.data.local.InMemoryHistoryStore
import com.thesis.geckowifi.data.local.InMemoryRegistrationCache
import com.thesis.geckowifi.data.local.InMemoryTrustPreferenceStore
import com.thesis.geckowifi.data.local.InMemoryVerdictStore
import androidx.lifecycle.viewModelScope
import com.thesis.geckowifi.data.model.VerificationState
import com.thesis.geckowifi.enterprise.EnterpriseOnboarding
import com.thesis.geckowifi.enterprise.InMemoryAccountStore
import com.thesis.geckowifi.sim.enterprise.EnterpriseLog
import com.thesis.geckowifi.sim.enterprise.GenuinePins
import com.thesis.geckowifi.sim.enterprise.SimOnboardingTransport
import com.thesis.geckowifi.sim.enterprise.SimRadius
import com.thesis.geckowifi.sim.enterprise.SimSupplicant
import com.thesis.geckowifi.verification.VerificationEngine
import com.thesis.geckowifi.discovery.RedirectProbeSource
import com.thesis.geckowifi.network.ScannedNetwork
import com.thesis.geckowifi.sim.clock.MutableClock
import com.thesis.geckowifi.sim.location.SimLocation
import com.thesis.geckowifi.sim.map.SimMapServer
import com.thesis.geckowifi.sim.net.Decision
import com.thesis.geckowifi.sim.net.RoutePolicy
import com.thesis.geckowifi.sim.net.SimRoute
import com.thesis.geckowifi.sim.net.VirtualNetwork
import com.thesis.geckowifi.sim.portal.SimConnectivityCheck
import com.thesis.geckowifi.sim.portal.SimInterceptor
import com.thesis.geckowifi.sim.portal.SimPortalServer
import com.thesis.geckowifi.sim.record.Invariants
import com.thesis.geckowifi.sim.record.Recorder
import com.thesis.geckowifi.sim.wifi.SimAccessPoint
import com.thesis.geckowifi.sim.wifi.SimWifi
import com.thesis.geckowifi.ui.CheckDetail
import com.thesis.geckowifi.ui.VerificationViewModel
import com.thesis.geckowifi.verification.CertProbe
import com.thesis.geckowifi.verification.DecisionCache
import com.thesis.geckowifi.verification.GeoQueryEncoder
import com.thesis.geckowifi.verification.currentAt
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExecutorCoroutineDispatcher
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.newSingleThreadContext
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import okhttp3.tls.HeldCertificate
import java.io.Closeable
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant

/**
 * One simulated world: the internet ([net]) with the map server and Android's
 * connectivity check on it, access points, portals, the device (WiFi,
 * location, mobile data or not), one clock, and the real
 * [VerificationViewModel] wired to all of it.
 *
 * The ViewModel runs on its own "main" thread ([Dispatchers.setMain]); user
 * actions are called on it like the UI would, and return once the ViewModel
 * is idle again (with a real-time timeout, so a hang fails the test).
 */
@OptIn(ExperimentalCoroutinesApi::class, DelicateCoroutinesApi::class)
class SimWorld(
    /** A phone with mobile data; false = the WiFi-only lab tablet. */
    val mobileData: Boolean = true,
    start: Instant = Instant.parse("2026-12-15T12:00:00Z"),
    /** The Android API level the enterprise flow assumes (on the JVM `Build.VERSION.SDK_INT` is 0). */
    val sdkInt: Int = 36
) : Closeable {

    private val closeables = ArrayList<Closeable>()
    /** Closed with the world. */
    fun <T : Closeable> owned(c: T): T = c.also { closeables += it }

    val clock = MutableClock(start)
    val net = VirtualNetwork()

    val map: SimMapServer = owned(SimMapServer(clock).start()).also { net.host(MAP_HOST, it.endpoint) }
    private val connectivityCheck = owned(SimConnectivityCheck().start())
        .also { net.host(SimConnectivityCheck.HOST, it.endpoint, port = 80) }

    val cellular: SimRoute? = if (mobileData) net.route("cellular") else null

    /** The device's default network: mobile data, or none (a tablet before any login). */
    val defaultRoute: SimRoute = cellular ?: net.route("no default network", RoutePolicy.OFFLINE)

    val wifi = SimWifi(cellular)

    /** For the invariants: the routes that are never the network under test. */
    val invariantContext: Invariants.Context
        get() = Invariants.Context(setOfNotNull(cellular?.name, defaultRoute.name), MAP_HOST, { GenuinePins.of(map) }, map.endpoint.name)
    val location = SimLocation(clock)

    /** The app's view of the map server: by name, unbound clients over [defaultRoute]. */
    val mapServer = map.mapServer(defaultRoute, baseUrl = MAP_URL)

    // ---- building the world ----

    /** A portal site for [host] presenting [certificate], started and owned by the world (not yet on any network). */
    fun portal(name: String, host: String, certificate: HeldCertificate, vararg chain: X509Certificate): SimPortalServer =
        owned(SimPortalServer(name, host, certificate, *chain).start())

    /** An openNDS-like interceptor that sends every plain-HTTP request to [portalUrl]. */
    fun interceptor(portalUrl: String, name: String = "openNDS"): SimInterceptor =
        owned(SimInterceptor(portalUrl, name).start())

    fun accessPoint(ssid: String, bssid: String, policy: RoutePolicy, capabilities: String = "[ESS]"): SimAccessPoint =
        wifi.add(SimAccessPoint(ssid, bssid, net, policy, capabilities))

    // ---- enterprise: the supplicant, onboarding sessions and the user's accounts ----

    val enterpriseLog = EnterpriseLog()
    val supplicant = SimSupplicant(wifi, clock, enterpriseLog)
    val onboardingTransport = SimOnboardingTransport(wifi, net, clock, enterpriseLog)
    val accounts = InMemoryAccountStore()

    /** An enterprise access point: [radius] answers 802.1X; after login the client gets [afterLogin]. */
    fun enterpriseAccessPoint(
        ssid: String, bssid: String, radius: SimRadius,
        capabilities: String = WPA2_ENTERPRISE, afterLogin: RoutePolicy = RoutePolicy.INTERNET
    ): SimAccessPoint = wifi.add(SimAccessPoint(ssid, bssid, net, afterLogin, capabilities, radius = radius))

    private fun enterpriseOnboarding() = EnterpriseOnboarding(
        transport = onboardingTransport,
        engineFor = { route ->
            VerificationEngine(mapServer.lookupClient(route, fallbackToDefault = false), CertProbe(),
                DecisionCache(clock = clock::millis), GeoQueryEncoder(), clock::instant)
        },
        realmClientFor = { route -> mapServer.realmClient(route) },
        installer = supplicant,
        association = supplicant,
        serverKey = mapServer.publicKey,
        clock = clock::instant,
        sdkInt = sdkInt
    )

    // ---- the app ----

    private val main: ExecutorCoroutineDispatcher = newSingleThreadContext("sim-main").also { Dispatchers.setMain(it) }
    private val mainThread: Thread = runBlocking(main) { Thread.currentThread() }

    val history = InMemoryHistoryStore()
    val verdicts = InMemoryVerdictStore()
    val registrationCache = InMemoryRegistrationCache()

    @Volatile private var built: VerificationViewModel? = null

    /** The app, built on first use (on the main thread, like an Activity's ViewModel). */
    val app: VerificationViewModel
        get() = built ?: synchronized(this) { built ?: onMain { buildApp() }.also { built = it } }

    private fun buildApp(): VerificationViewModel =
            VerificationViewModel(
                networkObserver = wifi,
                locationProvider = location,
                certProbe = CertProbe(),
                decisionCache = DecisionCache(clock = clock::millis),
                geoQueryEncoder = GeoQueryEncoder(),
                historyStore = history,
                trustPreferences = InMemoryTrustPreferenceStore(),
                enterpriseOnboarding = enterpriseOnboarding(),
                accountStore = accounts,
                profileInstaller = supplicant,
                hopSource = RedirectProbeSource(clock = clock::millis),
                verdictStore = verdicts,
                registrationCache = registrationCache,
                mapServer = mapServer,
                clock = clock,
                showDemoNetworks = false,
                // As on a device (3 s, 10 s, 30 s), without the waiting: one lookup right after a join.
                joinLookupDelaysMs = listOf(0L)
            )

    /** Runs [block] on the app's main thread; directly if already there (a nested runBlocking would deadlock). */
    fun <T> onMain(block: () -> T): T =
        if (Thread.currentThread() === mainThread) block() else runBlocking(main) { block() }

    /** Waits (real time) until the app has finished what it started. */
    fun awaitIdle(timeoutMs: Long = 15_000) {
        val until = System.currentTimeMillis() + timeoutMs
        var idleReads = 0
        while (idleReads < 2) {
            // Also background work such as realm-record fetches after a lookup.
            val busy = onMain { app.isRefreshing || app.activeCheck != null ||
                app.viewModelScope.coroutineContext[Job]!!.children.any { it.isActive } }
            idleReads = if (busy) 0 else idleReads + 1
            check(System.currentTimeMillis() < until) { "the app is still busy after $timeoutMs ms" }
            if (busy) Thread.sleep(10)
        }
    }

    // ---- user actions and world events: one recorded episode each ----

    val recorder = Recorder(enterpriseLog)

    /** Runs [action] as one episode of the recording, then waits for the app to be idle. */
    fun <T> episode(name: String, action: () -> T): T {
        val mark = recorder.mark(net, map, wifi, onMain { app.checks.size })
        val result = action()
        awaitIdle()
        onMain {
            recorder.close(name, mark, clock.millis(), net, map, wifi, app.checks, Recorder.AppState(
                current = app.current, pendingWarning = app.pendingWarning, pendingNotice = app.pendingNotice,
                certLookup = app.certLookup,
                saved = app.savedLookup?.let { Recorder.Saved(it.fetchedAt, it.currentAt, it.lat, it.lng, it.radiusMeters) },
                registrationsSavedAt = app.registrationsSavedAt,
                registeredHere = app.registeredHere.map { it.certificateId }
            ))
        }
        return result
    }

    /** The user opens the app and grants location: it scans and looks the place up. */
    fun opensApp() = episode("opens the app") { onMain { app.onPermissionResult(true) } }

    fun refreshes() = episode("refreshes") { onMain { app.refresh(userInitiated = true) } }

    /** The user taps the network [ssid] (the access point [bssid], if given) in the list; returns the check it gave. */
    fun tapsNetwork(ssid: String, bssid: String? = null): CheckDetail? = episode("taps $ssid${bssid?.let { " ($it)" } ?: ""}") {
        val network = onMain {
            app.scannedNetworks.filterIsInstance<ScannedNetwork.Real>()
                .firstOrNull { it.ssid == ssid && (bssid == null || it.bssid.equals(bssid, ignoreCase = true)) }
        } ?: error("$ssid${bssid?.let { " ($it)" } ?: ""} isn't in the app's list: ${onMain { app.scannedNetworks.map { it.ssid } }}")
        onMain { app.startCheck(network) }
    }.let { recorder.episodes.last().checks.lastOrNull() }

    /** The user adds an enterprise account in Settings. */
    fun addsAccount(identity: String, password: String) =
        episode("adds account $identity") { onMain { app.enterprise!!.addAccount(identity, password) } }

    /** The user fills in the sign-in sheet the app showed. */
    fun signsIn(identity: String, password: String) = episode("signs in as $identity") {
        onMain { app.enterprise!!.submitSignIn(identity, password) }
    }

    /** The user picks [identity] in the account chooser the app showed. */
    fun choosesAccount(identity: String) = episode("chooses $identity") {
        onMain {
            val enterprise = app.enterprise!!
            val id = enterprise.choice?.options?.firstOrNull { it.match.account.identity == identity }?.match?.account?.id
                ?: error("no chooser with $identity open")
            enterprise.choose(id)
        }
    }

    fun disconnects() = episode("disconnects") { onMain { app.disconnect() } }

    /** The device joins [ap] itself, through Android settings (with its password, if it has one). */
    fun deviceJoins(ap: SimAccessPoint) = episode("device joins $ap in Android settings") { wifi.deviceJoins(ap) }

    fun deviceLeaves() = episode("device leaves its WiFi") { wifi.deviceLeaves() }

    /** The user clears GECKO's saved data in Settings. */
    fun clearsSavedData() = episode("clears saved data") { onMain { app.clearSavedData() } }

    /**
     * The app is closed and started again: a new ViewModel on the same stores
     * (verdicts, history, saved answers), as after Android killed the process.
     */
    fun restartsApp() = episode("restarts the app") {
        wifi.forgetWatchers()
        onMain { built = buildApp() }
    }

    fun timePasses(by: Duration) = episode("$by passes") { clock.advance(by) }

    /**
     * The device moves. The list learns it at its next update (opening,
     * refresh, the 5-minute upkeep while visible); a check takes the newest
     * fix itself ([SimLocation] always has the current one).
     */
    fun deviceMovesTo(latitude: Double, longitude: Double, accuracyMeters: Float = 10f) =
        episode("device moves to $latitude, $longitude") { location.moveTo(latitude, longitude, accuracyMeters) }

    /** The map changes (and is released when the app next asks). */
    fun mapChanges(change: SimMapServer.() -> Unit) = episode("the map changes") { map.change() }

    // ---- what the app shows ----

    val verdict: VerificationState? get() = onMain { app.current?.result?.state }
    val reason: String? get() = onMain { app.current?.result?.reason }

    /** Whether the full-screen warning is up. */
    val warningShown: Boolean get() = onMain { app.pendingWarning != null }

    override fun close() {
        Dispatchers.resetMain()
        main.close()
        closeables.asReversed().forEach { runCatching { it.close() } }
    }

    companion object {
        const val MAP_HOST = "map.gecko.test"
        const val MAP_URL = "http://$MAP_HOST:1234"
        const val WPA2_ENTERPRISE = "[RSN-EAP/SHA1-CCMP][ESS]"
        const val WPA3_ENTERPRISE = "[RSN-EAP/SHA256-CCMP][MFPR][MFPC][ESS]"
        const val WPA3_TRANSITION = "[RSN-EAP/SHA1+EAP/SHA256-CCMP][MFPC][ESS]"

        /**
         * A portal network before login, as openNDS does it: the map server and
         * the portal reachable (walled garden), every other plain-HTTP request
         * answered by [interceptor], everything else refused. [portalSites]
         * maps hostnames to the sites this AP's DNS points them at.
         */
        fun walledGarden(interceptor: SimInterceptor, vararg portalSites: Pair<String, SimPortalServer>): RoutePolicy =
            RoutePolicy.Builder().apply {
                allow(MAP_HOST)
                for ((host, site) in portalSites) {
                    send(host, port = 80, to = site.httpEndpoint)
                    send(host, port = 443, to = site.httpsEndpoint)
                }
                send("*", port = 80, to = interceptor.endpoint)
                otherwise(Decision.Refused)
            }.build()
    }
}
