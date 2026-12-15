package com.thesis.geckowifi.network

/**
 * The device's WiFi as the app sees it: what is in range, joining and leaving
 * networks, and the device's own connection. On a device: [NetworkObserver].
 * Tests provide a simulated environment instead, with access points that
 * behave as a scenario says.
 */
interface WifiEnvironment {
    /** The WiFi network the app itself joined via [join], while it is still up. */
    val joinedNetwork: Route?

    /**
     * The WiFi network the device itself is on (see [watchDeviceWifi]), or null.
     * Binding to it reaches the network right after joining, before Android
     * makes it the default route (e.g. behind a captive portal).
     */
    val deviceWifiNetwork: Route?

    /** The last scan's access points. */
    fun scanResults(): List<ScannedNetwork.Real>

    /** Asks for a fresh scan; [onResults] is called once it finished, or right away if it was refused. */
    fun requestScan(onResults: () -> Unit)

    /**
     * Joins the open network [ssid], at [bssid] when given, for the app only
     * (never the device's default route). Null if it couldn't be joined in
     * [timeoutMs]. The connection stays up until [leave] or the next join.
     */
    suspend fun join(ssid: String, bssid: String?, timeoutMs: Int = 60_000): Route?

    /** Releases the network joined by [join], if any. */
    fun leave()

    /** Calls [onChange] with the SSID of the device's own WiFi connection (or null), now and on every change. */
    fun watchDeviceWifi(onChange: (String?) -> Unit)

    /** Calls [onOnline] whenever the device's default network gains working internet. */
    fun watchInternet(onOnline: () -> Unit)

    fun isWifiEnabled(): Boolean

    /** SSID of the network the device itself is connected to (not the app's own join), or null. */
    fun connectedSsid(): String?

    /** BSSID of the access point the device itself is connected to, or null. */
    fun connectedBssid(): String?

    /** A cellular route, if the device has one. */
    fun cellularNetwork(): Route?
}
