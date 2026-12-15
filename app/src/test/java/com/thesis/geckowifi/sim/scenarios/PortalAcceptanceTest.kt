package com.thesis.geckowifi.sim.scenarios

import com.thesis.geckowifi.data.model.VerificationState.CONFLICT
import com.thesis.geckowifi.data.model.VerificationState.VERIFIED
import com.thesis.geckowifi.sim.map.MapBehaviour
import com.thesis.geckowifi.sim.net.Decision
import com.thesis.geckowifi.sim.pki.TestPki
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.GENUINE_BSSID
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.PORTAL_HOST
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.SSID
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.TWIN_BSSID
import com.thesis.geckowifi.sim.world.SimWorld
import org.junit.Test

/**
 * The airport's open network with a captive portal ([Airport], lab router A).
 * Every scenario runs on a phone with mobile data and on the WiFi-only lab
 * tablet, which reach the map server over different routes; the invariants
 * are checked after each.
 */
class PortalAcceptanceTest {

    @Test
    fun `genuine portal is verified`() = onBothDevices {
        lateinit var airport: Airport
        given { airport = airport() }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe VERIFIED
            warningShown shouldBe false
            presentedKeys.last() shouldBe TestPki.spkiSha256(airport.genuineKey)
            expect("the probe went over the airport WiFi only", probeRoutes(world) == setOf(airport.genuineAp.route.name))
            expect("the map lookup went over ${mapRoute(world, airport.genuineAp.route.name)}",
                mapRoutes(world).contains(mapRoute(world, airport.genuineAp.route.name)))
        }
    }

    @Test
    fun `S1 clone with its own key is a conflict`() = onBothDevices {
        lateinit var airport: Airport
        lateinit var twin: Airport.EvilTwin
        given { airport = airport(); twin = airport.evilTwin() }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then {
            verdict shouldBe CONFLICT
            warningShown shouldBe true
            presentedKeys.last() shouldBe TestPki.spkiSha256(twin.key)
            expect("the probe went over the twin only", probeRoutes(world) == setOf(twin.ap.route.name))
            expect("the genuine portal was never contacted", airport.genuinePortal.seen.isEmpty())
        }
    }

    @Test
    fun `a forged map answer during a check is a conflict, never verified`() = onBothDevices {
        given { airport() }
        whenUser {
            opensApp()
            map.behaviour = MapBehaviour.WrongKey
            tapsNetwork(SSID, GENUINE_BSSID)
        }
        then {
            verdict shouldBe CONFLICT
            warningShown shouldBe true
        }
    }

    @Test
    fun `an unreachable map server never warns`() = onBothDevices {
        given { airport() }
        whenUser {
            map.behaviour = MapBehaviour.Unreachable
            opensApp()
            tapsNetwork(SSID, GENUINE_BSSID)
        }
        then {
            expect("not a conflict: $verdict", verdict != CONFLICT)
            warningShown shouldBe false
        }
    }

    private companion object {
        /** The routes the portal probe used. */
        fun probeRoutes(world: SimWorld) = world.net.traffic
            .filter { it.host == "connectivitycheck.gstatic.com" || it.host == PORTAL_HOST }
            .map { it.route }.toSet()

        /** The routes map answers came over. */
        fun mapRoutes(world: SimWorld) = world.net.traffic
            .filter { it.host == SimWorld.MAP_HOST && it.decision is Decision.To }
            .map { it.route }.toSet()

        /** Where the map lookup should go: mobile data on a phone, the joined WiFi on the tablet. */
        fun mapRoute(world: SimWorld, joined: String) = world.cellular?.name ?: joined
    }
}
