package com.thesis.geckowifi.sim.wifi

import com.thesis.geckowifi.network.Route
import com.thesis.geckowifi.network.RsnProfile
import com.thesis.geckowifi.network.ScannedNetwork
import com.thesis.geckowifi.network.WifiEnvironment
import com.thesis.geckowifi.sim.net.RoutePolicy
import com.thesis.geckowifi.sim.net.SimRoute
import com.thesis.geckowifi.sim.net.VirtualNetwork
import java.util.concurrent.CopyOnWriteArrayList

/**
 * An access point of the simulated world. Its [route] is what a client that
 * joins it gets; the route's policy is what the AP does with the client's
 * traffic (a walled garden before login, the internet after, an attacker's
 * interception, ...) and may change while the world runs.
 */
class SimAccessPoint(
    val ssid: String,
    val bssid: String,
    network: VirtualNetwork,
    policy: RoutePolicy,
    /** As Android builds it from the beacon, e.g. `[ESS]` (open) or `[RSN-PSK-CCMP][ESS]`. */
    val capabilities: String = "[ESS]",
    val frequencyMhz: Int = 2437,
    @Volatile var rssi: Int = -50,
    @Volatile var inRange: Boolean = true,
    /** The 802.1X side, for an enterprise access point; null otherwise. */
    @Volatile var radius: com.thesis.geckowifi.sim.enterprise.SimRadius? = null
) {
    val route: SimRoute = network.route("wifi:$ssid/$bssid", policy)

    val scanned: ScannedNetwork.Real
        get() = ScannedNetwork.Real(ssid, bssid, RsnProfile.fromCapabilities(capabilities), frequencyMhz, rssi)

    override fun toString() = "$ssid ($bssid)"
}

/**
 * The device's WiFi for the app ([WifiEnvironment]): scans see the access
 * points in range, the app's own join (open networks only, as on a device)
 * gets the AP's route, and the device's own connection (through Android
 * settings) is driven by the scenario with [deviceJoins] / [deviceLeaves].
 * [cellular] is the device's mobile data, null for a WiFi-only tablet.
 */
class SimWifi(private val cellular: Route?) : WifiEnvironment {

    /** One app join, for the recorder. */
    data class Join(val ssid: String, val bssid: String?, val joined: SimAccessPoint?)

    val accessPoints: MutableList<SimAccessPoint> = CopyOnWriteArrayList()
    val joins: MutableList<Join> = CopyOnWriteArrayList()

    @Volatile var wifiEnabled: Boolean = true

    /** Whether the user approves the system's join dialog. */
    @Volatile var userAcceptsJoin: Boolean = true

    @Volatile private var joined: SimAccessPoint? = null
    @Volatile private var device: SimAccessPoint? = null
    private val deviceWatchers = CopyOnWriteArrayList<(String?) -> Unit>()
    private val internetWatchers = CopyOnWriteArrayList<() -> Unit>()

    fun add(ap: SimAccessPoint): SimAccessPoint = ap.also { accessPoints += it }

    override val joinedNetwork: Route? get() = joined?.route
    override val deviceWifiNetwork: Route? get() = device?.route

    override fun scanResults(): List<ScannedNetwork.Real> =
        if (!wifiEnabled) emptyList() else accessPoints.filter { it.inRange }.map { it.scanned }

    override fun requestScan(onResults: () -> Unit) = onResults()

    override suspend fun join(ssid: String, bssid: String?, timeoutMs: Int): Route? {
        val ap = accessPoints.firstOrNull {
            it.inRange && it.ssid == ssid && (bssid == null || it.bssid.equals(bssid, ignoreCase = true))
        }?.takeIf { wifiEnabled && userAcceptsJoin && it.scanned.isOpen }
        joins += Join(ssid, bssid, ap)
        joined = ap
        return ap?.route
    }

    override fun leave() {
        joined = null
    }

    override fun watchDeviceWifi(onChange: (String?) -> Unit) { deviceWatchers += onChange }
    override fun watchInternet(onOnline: () -> Unit) { internetWatchers += onOnline }
    override fun isWifiEnabled() = wifiEnabled
    override fun connectedSsid(): String? = device?.ssid
    override fun connectedBssid(): String? = device?.bssid
    override fun cellularNetwork(): Route? = cellular

    /** The device joins [ap] through Android settings (with its password, if any). */
    fun deviceJoins(ap: SimAccessPoint) {
        device = ap
        deviceWatchers.forEach { it(ap.ssid) }
    }

    /** Drops the app's watchers, when the app is restarted (the old one is gone). */
    fun forgetWatchers() {
        deviceWatchers.clear()
        internetWatchers.clear()
    }

    fun deviceLeaves() {
        device = null
        deviceWatchers.forEach { it(null) }
    }

    /** The default network got internet (e.g. after a portal login). */
    fun internetComesBack() = internetWatchers.forEach { it() }
}
