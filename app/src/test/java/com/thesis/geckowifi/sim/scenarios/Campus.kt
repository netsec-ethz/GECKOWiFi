package com.thesis.geckowifi.sim.scenarios

import com.thesis.geckowifi.data.model.WiFiAuthMode
import com.thesis.geckowifi.sim.certs.RealmRecordBuilder
import com.thesis.geckowifi.sim.certs.geoCert
import com.thesis.geckowifi.sim.enterprise.OnboardingPki
import com.thesis.geckowifi.sim.enterprise.ServerChain
import com.thesis.geckowifi.sim.enterprise.SimRadius
import com.thesis.geckowifi.sim.map.SimMapServer
import com.thesis.geckowifi.sim.net.Decision
import com.thesis.geckowifi.sim.net.RoutePolicy
import com.thesis.geckowifi.sim.pki.TestPki
import com.thesis.geckowifi.sim.wifi.SimAccessPoint
import com.thesis.geckowifi.sim.world.SimWorld
import com.thesis.geckowifi.sim.world.SimWorld.Companion.MAP_HOST
import okhttp3.tls.HeldCertificate
import java.time.Instant

/**
 * The enterprise world of catalogue 9.3: Uni Wipkingen's "eduroam" (a site in
 * the eduroam federation with its own users' realm `uni-wipkingen.ch`), a
 * visitor's home university `homeuni.test` with a realm record in eduroam,
 * and the attacker's access points. Mirrors the lab's enterprise setup
 * (Router A + FreeRADIUS, the onboarding identity, a rogue hostapd).
 */
class Campus(
    private val world: SimWorld,
    /** Registered modes of the site ("wpa2-enterprise", "wpa3-enterprise"). */
    authModes: List<String> = listOf("wpa2-enterprise"),
    /** Whether the site's registration includes its CA certificate (without it, nothing can be pinned). */
    withCaCertificate: Boolean = true
) {
    val siteCa: HeldCertificate = TestPki.ca("Uni Wipkingen RADIUS CA")
    val homeCa: HeldCertificate = TestPki.ca("Home University RADIUS CA")
    val rogueCa: HeldCertificate = TestPki.ca("Rogue RADIUS CA")

    val siteServer = chain(SITE_RADIUS, siteCa)
    val homeServer = chain(HOME_RADIUS, homeCa)

    val registration: ByteArray = geoCert("uni-wipkingen-eduroam") {
        domain = "uni-wipkingen.ch"
        square(LAT, LNG, sideMeters = 300.0)
        wifi {
            ssid = SSID
            authModes(*authModes.toTypedArray())
            enterprise(FEDERATION) {
                aaa(LOCAL_REALM, ca = siteCa.certificate, serverNames = listOf(SITE_RADIUS), withCaCertificate = withCaCertificate)
            }
        }
    }

    init {
        world.map.register(registration)
        world.location.moveTo(LAT, LNG)
    }

    /** The home university's record in [federation], valid [validFrom]..[expiresAt]. */
    fun homeRecord(
        federation: String = FEDERATION,
        expiresAt: Instant = Instant.parse("2030-01-01T00:00:00Z"),
        validFrom: Instant? = null
    ): ByteArray = RealmRecordBuilder.record(federation, VISITOR_REALM, listOf(homeCa.certificate), listOf(HOME_RADIUS),
        expiresAt = expiresAt, validFrom = validFrom, displayName = "Home University")
        .also { world.map.putRecord(it) }

    /** Only the map server, as the onboarding walled garden is meant to be. */
    val mapOnly: RoutePolicy = RoutePolicy.Builder().apply { allow(MAP_HOST); otherwise(Decision.Refused) }.build()

    /** The site's RADIUS: its own users locally, eduroam visitors proxied to their home server. */
    fun genuineRadius(negotiated: WiFiAuthMode? = null, accepts: (String, String) -> Boolean = { _, _ -> true }) = SimRadius(
        serverFor = { realm ->
            when (realm) {
                LOCAL_REALM -> siteServer
                VISITOR_REALM -> homeServer
                else -> null
            }
        },
        onboardingServer = OnboardingPki.server(),
        onboardingPolicy = mapOnly,
        accepts = accepts,
        negotiated = negotiated
    )

    fun genuineAp(
        bssid: String = GENUINE_BSSID,
        capabilities: String = SimWorld.WPA2_ENTERPRISE,
        radius: SimRadius = genuineRadius()
    ): SimAccessPoint = world.enterpriseAccessPoint(SSID, bssid, radius, capabilities)

    /**
     * A rogue "eduroam": its own RADIUS presenting [server] for every realm,
     * GECKO onboarding with its own (valid) onboarding certificate, and an
     * onboarding session that reaches [onboarding] (the real map by default:
     * relaying it costs the attacker nothing).
     */
    fun rogueAp(
        server: ServerChain,
        onboarding: RoutePolicy = mapOnly,
        bssid: String = ROGUE_BSSID,
        withOnboarding: Boolean = true
    ): SimAccessPoint = world.enterpriseAccessPoint(SSID, bssid, SimRadius(
        serverFor = { server },
        onboardingServer = if (withOnboarding) OnboardingPki.server() else null,
        onboardingPolicy = onboarding
    ), afterLogin = RoutePolicy.INTERNET).also { it.rssi = -35 }

    /** A map server of the attacker's own (its own key), with the attacker's registration for "eduroam" here. */
    fun attackerMap(): SimMapServer {
        val fake = world.owned(SimMapServer(world.clock, name = "attacker's map server").start())
        fake.register(geoCert("uni-wipkingen-eduroam") {
            domain = "uni-wipkingen.ch"
            square(LAT, LNG, sideMeters = 300.0)
            wifi {
                ssid = SSID
                authModes("wpa2-enterprise")
                enterprise(FEDERATION) {
                    aaa(LOCAL_REALM, ca = rogueCa.certificate, serverNames = listOf(SITE_RADIUS))
                    aaa(VISITOR_REALM, ca = rogueCa.certificate, serverNames = listOf(HOME_RADIUS))
                }
            }
        })
        return fake
    }

    fun chain(name: String, ca: HeldCertificate) = ServerChain(name, listOf(TestPki.server(name, issuer = ca).certificate))

    companion object {
        const val SSID = "eduroam"
        const val FEDERATION = "eduroam"
        const val LAT = 47.3763
        const val LNG = 8.5476
        const val LOCAL_REALM = "uni-wipkingen.ch"
        const val VISITOR_REALM = "homeuni.test"
        const val SITE_RADIUS = "radius.uni-wipkingen.ch"
        const val HOME_RADIUS = "radius.homeuni.test"
        const val LOCAL_USER = "pablo@uni-wipkingen.ch"
        const val VISITOR = "anna@homeuni.test"
        const val GENUINE_BSSID = "aa:bb:cc:00:10:01"
        const val GENUINE_BSSID_2 = "aa:bb:cc:00:10:02"
        const val ROGUE_BSSID = "aa:bb:cc:00:10:66"
    }
}
