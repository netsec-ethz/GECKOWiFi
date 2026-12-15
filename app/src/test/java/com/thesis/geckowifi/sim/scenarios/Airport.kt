package com.thesis.geckowifi.sim.scenarios

import com.thesis.geckowifi.sim.certs.geoCert
import com.thesis.geckowifi.sim.clock.MutableClock
import com.thesis.geckowifi.sim.net.Decision
import com.thesis.geckowifi.sim.net.Endpoint
import com.thesis.geckowifi.sim.net.RoutePolicy
import com.thesis.geckowifi.sim.net.policy
import com.thesis.geckowifi.sim.pki.TestPki
import com.thesis.geckowifi.sim.portal.SimPortalServer
import com.thesis.geckowifi.sim.portal.SimPortalServer.Companion.redirect
import com.thesis.geckowifi.sim.wifi.SimAccessPoint
import com.thesis.geckowifi.sim.world.SimWorld
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.tls.HeldCertificate
import java.time.Duration
import java.time.Instant

/**
 * The lab's airport in a world: the open network "Wipkingen Airport Free"
 * (router A, `portal/config/genuine.json`) with its captive portal at
 * `login.airport-wipkingen.com` and payment page at `pay.airport-wipkingen.com`,
 * its registration on the map (both domains pinned), and the device at the gate.
 *
 * The genuine portal starts with the plain flow; [bounce] and [paymentByRedirect]
 * switch it to `genuine-bounce.json` and `genuine-pay-redirect.json`. The
 * attacker's twins (router B, `portal/config/scenarios/s*.json`) are built by
 * the functions named after their lab scenario.
 */
class Airport(
    val world: SimWorld,
    ssidShared: Boolean = false,
    /** The registration's validity; the default is valid throughout every scenario. */
    validFrom: Instant? = null,
    validUntil: Instant = Instant.parse("2035-01-01T00:00:00Z"),
    /** The registration's altitudes (metres), e.g. one floor of the terminal; the default covers everything. */
    altitudes: ClosedFloatingPointRange<Double> = -500.0..9000.0
) {
    val genuineKey: HeldCertificate = TestPki.server(PORTAL_HOST)
    val genuinePayKey: HeldCertificate = TestPki.server(PAY_HOST)
    val genuinePortal: SimPortalServer = world.portal("genuine portal", PORTAL_HOST, genuineKey)
    val genuinePay: SimPortalServer = world.portal("genuine payment", PAY_HOST, genuinePayKey).apply { onHttps = { checkoutPage(PAY_HOST) } }

    /** Router A: openNDS, its walled garden opening the map server and both portal sites. */
    val genuineAp: SimAccessPoint = accessPoint(GENUINE_BSSID, PORTAL_URL) {
        site(PORTAL_HOST, genuinePortal)
        site(PAY_HOST, genuinePay)
    }

    /** The registration as the map holds it. */
    val registration: ByteArray = geoCert("wipkingen-airport-free") {
        domain = "airport-wipkingen.com"
        notValidBefore = validFrom
        notValidAfter = validUntil
        square(LAT, LNG, sideMeters = 400.0, minAltitude = altitudes.start, maxAltitude = altitudes.endInclusive)
        wifi {
            ssid = SSID
            this.ssidShared = ssidShared
            authModes("open")
            portal {
                primary(PORTAL_HOST, genuineKey.certificate)
                delegate(PAY_HOST, genuinePayKey.certificate)
            }
        }
    }

    init {
        world.map.register(registration)
        world.location.moveTo(LAT, LNG, accuracyMeters = 10f)
    }

    // ---- the genuine portal's flows ----

    /**
     * `genuine-bounce.json`: the first HTTPS page sends the browser down to a
     * plain-HTTP `/continue` hop, which goes back up to the login page. The
     * plain hop is what a relaying twin rewrites (S3).
     */
    fun bounce() {
        genuinePortal.onHttps = { r -> if (r.pathOnly == "/") redirect("http://$PORTAL_HOST/continue${r.queryPart}") else genuinePortal.loginPage() }
        genuinePortal.onHttp = { r -> if (r.pathOnly == "/continue") redirect("https://$PORTAL_HOST/login${r.queryPart}") else genuinePortal.upgradeToHttps(r) }
    }

    /** `genuine-pay-redirect.json`: the login page goes straight to the payment delegate with a 302. */
    fun paymentByRedirect() {
        genuinePortal.onHttps = { r ->
            if (r.pathOnly == "/") redirect("https://$PAY_HOST/checkout${r.queryPart}") else genuinePortal.loginPage()
        }
    }

    // ---- the attacker's twins (router B) ----

    /** An evil twin: its access point, the attacker's sites, and the key it presents for the genuine name (if it does). */
    class Twin(val ap: SimAccessPoint, val sites: List<SimPortalServer>, val key: HeldCertificate?)

    /** S0 (`s0-relay.json`): every HTTPS connection to the airport's names passed through to the genuine servers. */
    fun s0Relay(): Twin {
        val plain = attackerSite(PORTAL_HOST)
        val ap = accessPoint(TWIN_BSSID, PORTAL_URL) {
            send(PORTAL_HOST, port = 80, to = plain.httpEndpoint)
            send(PORTAL_HOST, port = 443, to = genuinePortal.httpsEndpoint)
            send(PAY_HOST, port = 443, to = genuinePay.httpsEndpoint)
        }
        return Twin(ap, listOf(plain), null)
    }

    /** S1 (`s1-clone.json`): a copy of the portal at the genuine name, with the attacker's own key. */
    fun s1Clone(key: HeldCertificate = TestPki.server(PORTAL_HOST), bssid: String = TWIN_BSSID, blockMap: Boolean = false): Twin {
        val clone = attackerSite(PORTAL_HOST, key)
        val ap = accessPoint(bssid, PORTAL_URL, blockMap = blockMap) { site(PORTAL_HOST, clone) }
        return Twin(ap, listOf(clone), key)
    }

    /** S2 (`s2-lookalike.json`): the attacker's own portal at a lookalike domain. */
    fun s2Lookalike(): Twin {
        val site = attackerSite(LOOKALIKE_HOST)
        val ap = accessPoint(TWIN_BSSID, "http://$LOOKALIKE_HOST/") { site(LOOKALIKE_HOST, site) }
        return Twin(ap, listOf(site), site.certificate)
    }

    /** How S3's twin moves the browser from the genuine name to its own page at `/continue`. */
    enum class Switch { REDIRECT, META_REFRESH, REFRESH_HEADER, JAVASCRIPT }

    /**
     * S3 / S3m / S3h / S3j: HTTPS to the genuine portal relayed (the genuine
     * key), but the genuine flow's plain `/continue` hop ([bounce]) answered by
     * the twin, which switches to `login.evil.lab` (the attacker's key).
     */
    fun s3Switch(how: Switch): Twin {
        val evil = attackerSite(EVIL_HOST)
        val plain = attackerSite(PORTAL_HOST).apply {
            onHttp = { r ->
                if (r.pathOnly != "/continue") upgradeToHttps(r) else when (how) {
                    Switch.REDIRECT -> redirect(EVIL_URL)
                    Switch.META_REFRESH -> html("""<meta http-equiv="refresh" content="5; url=$EVIL_URL">Continue""")
                    Switch.REFRESH_HEADER -> html("Continue").setHeader("Refresh", "5; url=$EVIL_URL")
                    Switch.JAVASCRIPT -> html("""<script>location.href = "$EVIL_URL";</script>""")
                }
            }
        }
        val ap = accessPoint(TWIN_BSSID, PORTAL_URL) {
            send(PORTAL_HOST, port = 80, to = plain.httpEndpoint)
            send(PORTAL_HOST, port = 443, to = genuinePortal.httpsEndpoint)
            site(EVIL_HOST, evil)
        }
        return Twin(ap, listOf(plain, evil), evil.certificate)
    }

    /**
     * S4a / S4b (`s4a-payment.json`): the login page relayed (the genuine key),
     * the payment page served by the attacker with its own key. With
     * [paymentByRedirect] the probe reaches it (S4a); with the genuine plain
     * flow only a button on the login page leads there (S4b).
     */
    fun s4Payment(): Twin {
        val plain = attackerSite(PORTAL_HOST)
        val pay = attackerSite(PAY_HOST).apply { onHttps = { checkoutPage(PAY_HOST) } }
        val ap = accessPoint(TWIN_BSSID, PORTAL_URL) {
            send(PORTAL_HOST, port = 80, to = plain.httpEndpoint)
            send(PORTAL_HOST, port = 443, to = genuinePortal.httpsEndpoint)
            site(PAY_HOST, pay)
        }
        return Twin(ap, listOf(plain, pay), pay.certificate)
    }

    /**
     * S5a (`s5a-timer.json`): the portal relayed for [relayFor] after the
     * device's first connection, then the attacker's own copy (its own key).
     */
    fun s5aRelayThenClone(clock: MutableClock, relayFor: Duration = Duration.ofSeconds(60)): Twin {
        val plain = attackerSite(PORTAL_HOST)
        val clone = attackerSite(PORTAL_HOST)
        var relayUntil: Instant? = null
        val timed = Endpoint("relay, then the attacker's copy") {
            val until = relayUntil ?: clock.instant().plus(relayFor).also { relayUntil = it }
            if (clock.instant().isBefore(until)) genuinePortal.httpsEndpoint.localPort else clone.httpsEndpoint.localPort
        }
        val ap = accessPoint(TWIN_BSSID, PORTAL_URL) {
            send(PORTAL_HOST, port = 80, to = plain.httpEndpoint)
            send(PORTAL_HOST, port = 443, to = timed)
        }
        return Twin(ap, listOf(plain, clone), clone.certificate)
    }

    /**
     * S5b (`s5b-ua.json`): on the plain hop, a request whose User-Agent is the
     * app's old probe User-Agent goes the genuine way (relayed), every other
     * client to `login.evil.lab`.
     */
    fun s5bUserAgent(): Twin = s5bProbeRecognisedBy { it.getHeader("User-Agent").orEmpty().contains(PROBE_USER_AGENT) }

    /**
     * S5b with any other way to tell the probe from a browser: requests for
     * which [isProbe] holds go the genuine way, every other client to `login.evil.lab`.
     */
    fun s5bProbeRecognisedBy(isProbe: (RecordedRequest) -> Boolean): Twin {
        val evil = attackerSite(EVIL_HOST)
        val plain = attackerSite(PORTAL_HOST).apply {
            onHttp = { r -> if (isProbe(r)) upgradeToHttps(r) else redirect(EVIL_URL) }
        }
        val ap = accessPoint(TWIN_BSSID, PORTAL_URL) {
            send(PORTAL_HOST, port = 80, to = plain.httpEndpoint)
            send(PORTAL_HOST, port = 443, to = genuinePortal.httpsEndpoint)
            site(EVIL_HOST, evil)
        }
        return Twin(ap, listOf(plain, evil), evil.certificate)
    }

    /**
     * S5c (`s5c-after-accept.json`): the attacker's copy (its own key) sends
     * the user to `login.evil.lab` only after they accept the terms. Switching
     * after "Accept" needs the POST, which a relay can't see inside TLS: so the
     * twin must present its own key on the login page already.
     */
    fun s5cAfterAccept(): Twin {
        val clone = attackerSite(PORTAL_HOST).apply {
            onHttps = { r -> if (r.method == "POST" && r.pathOnly == "/accept") redirect(EVIL_URL) else loginPage() }
        }
        val ap = accessPoint(TWIN_BSSID, PORTAL_URL) { site(PORTAL_HOST, clone) }
        return Twin(ap, listOf(clone), clone.certificate)
    }

    /** S6 (`s6-http-only.json`): the login page at the genuine name over plain HTTP, no TLS at all. */
    fun s6HttpOnly(): Twin {
        val plain = attackerSite(PORTAL_HOST).apply { onHttp = { loginPage() } }
        val ap = accessPoint(TWIN_BSSID, PORTAL_URL) { send(PORTAL_HOST, port = 80, to = plain.httpEndpoint) }
        return Twin(ap, listOf(plain), null)
    }

    /** S7: S1, and the twin refuses connections to the map server. */
    fun s7MapBlocked(): Twin = s1Clone(blockMap = true)

    // ---- building blocks ----

    /**
     * An access point for [ssid] with openNDS sending every plain-HTTP request
     * to [fasUrl]: before login only the map server (unless [blockMap]) and
     * what [routes] adds are reachable.
     */
    fun accessPoint(
        bssid: String, fasUrl: String, ssid: String = SSID, capabilities: String = "[ESS]",
        blockMap: Boolean = false, routes: RoutePolicy.Builder.() -> Unit
    ): SimAccessPoint {
        val openNds = world.interceptor(fasUrl, "openNDS on $bssid")
        return world.accessPoint(ssid, bssid, policy {
            if (blockMap) refuse(SimWorld.MAP_HOST) else allow(SimWorld.MAP_HOST)
            routes()
            send("*", port = 80, to = openNds.endpoint)
            otherwise(Decision.Refused)
        }, capabilities)
    }

    /** The internet as a device sees it after the portal's login: [routes] first, everything else reachable. */
    fun loggedIn(routes: RoutePolicy.Builder.() -> Unit = {}): RoutePolicy = policy {
        routes()
        otherwiseAllow()
    }

    /** A site of the attacker for [host], with its own key unless given. */
    fun attackerSite(host: String, key: HeldCertificate = TestPki.server(host)): SimPortalServer =
        world.portal("attacker's $host", host, key)

    companion object {
        const val SSID = "Wipkingen Airport Free"
        const val GENUINE_BSSID = "aa:bb:cc:00:00:01"
        const val TWIN_BSSID = "aa:bb:cc:00:00:02"
        const val PORTAL_HOST = "login.airport-wipkingen.com"
        const val PORTAL_URL = "http://$PORTAL_HOST/"
        const val PAY_HOST = "pay.airport-wipkingen.com"
        const val LOOKALIKE_HOST = "login.wipkingen-airport.com"
        const val EVIL_HOST = "login.evil.lab"
        const val EVIL_URL = "https://$EVIL_HOST/"
        const val PROBE_USER_AGENT = "GECKOGuard-PortalProbe"
        const val LAT = 47.3769
        const val LNG = 8.5417
    }
}

fun SimWorld.airport(ssidShared: Boolean = false) = Airport(this, ssidShared)

/** [host] reachable at [site] on ports 80 and 443 (the AP's DNS points the name there). */
fun RoutePolicy.Builder.site(host: String, site: SimPortalServer) {
    send(host, port = 80, to = site.httpEndpoint)
    send(host, port = 443, to = site.httpsEndpoint)
}

val RecordedRequest.pathOnly: String get() = requestUrl?.encodedPath ?: "/"
val RecordedRequest.queryPart: String get() = requestUrl?.encodedQuery?.let { "?$it" }.orEmpty()

fun html(body: String): MockResponse = MockResponse().setHeader("Content-Type", "text/html; charset=utf-8").setBody(body)

fun checkoutPage(host: String): MockResponse = html("<title>Payment at $host</title><form method=post>Card number <input name=cc_number></form>")
