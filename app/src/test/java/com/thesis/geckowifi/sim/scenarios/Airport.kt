package com.thesis.geckowifi.sim.scenarios

import com.thesis.geckowifi.sim.certs.geoCert
import com.thesis.geckowifi.sim.pki.TestPki
import com.thesis.geckowifi.sim.portal.SimPortalServer
import com.thesis.geckowifi.sim.wifi.SimAccessPoint
import com.thesis.geckowifi.sim.world.SimWorld
import com.thesis.geckowifi.sim.world.SimWorld.Companion.walledGarden
import okhttp3.tls.HeldCertificate

/**
 * The lab's airport (router A, `portal/config/genuine.json`) in a world: the
 * open network "Wipkingen Airport Free" with a captive portal at
 * `login.airport-wipkingen.com`, its registration on the map (pinning the
 * genuine portal key), and the device at the gate.
 */
class Airport(val world: SimWorld) {
    val genuineKey: HeldCertificate = TestPki.server(PORTAL_HOST)
    val genuinePortal: SimPortalServer = world.portal("genuine portal", PORTAL_HOST, genuineKey)
    val genuineAp: SimAccessPoint = world.accessPoint(SSID, GENUINE_BSSID,
        walledGarden(world.interceptor(PORTAL_URL), PORTAL_HOST to genuinePortal))

    /** The registration as the map holds it. */
    val registration: ByteArray = geoCert("wipkingen-airport-free") {
        domain = "airport-wipkingen.com"
        square(LAT, LNG, sideMeters = 400.0)
        wifi {
            ssid = SSID
            authModes("open")
            portal { primary(PORTAL_HOST, genuineKey.certificate) }
        }
    }

    init {
        world.map.register(registration)
        world.location.moveTo(LAT, LNG, accuracyMeters = 10f)
    }

    /** An attacker's access point with the airport's SSID, and the site it shows at the portal's name. */
    class EvilTwin(val ap: SimAccessPoint, val portal: SimPortalServer, val key: HeldCertificate)

    /**
     * S1 (`s1-clone.json`): an evil twin whose openNDS and DNS lead to its own
     * portal at the genuine hostname, presenting [key] (by default its own,
     * self-signed).
     */
    fun evilTwin(key: HeldCertificate = TestPki.server(PORTAL_HOST), bssid: String = TWIN_BSSID): EvilTwin {
        val portal = world.portal("attacker portal", PORTAL_HOST, key)
        val ap = world.accessPoint(SSID, bssid,
            walledGarden(world.interceptor(PORTAL_URL, "attacker's openNDS"), PORTAL_HOST to portal))
        return EvilTwin(ap, portal, key)
    }

    companion object {
        const val SSID = "Wipkingen Airport Free"
        const val GENUINE_BSSID = "aa:bb:cc:00:00:01"
        const val TWIN_BSSID = "aa:bb:cc:00:00:02"
        const val PORTAL_HOST = "login.airport-wipkingen.com"
        const val PORTAL_URL = "http://$PORTAL_HOST/"
        const val LAT = 47.3769
        const val LNG = 8.5417
    }
}

fun SimWorld.airport() = Airport(this)
