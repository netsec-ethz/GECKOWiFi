package com.thesis.geckowifi.sim.scenarios

import com.thesis.geckowifi.data.model.VerificationState.CONFLICT
import com.thesis.geckowifi.data.model.VerificationState.UNREACHABLE
import com.thesis.geckowifi.data.model.VerificationState.UNVERIFIED
import com.thesis.geckowifi.data.model.VerificationState.VERIFIED
import com.thesis.geckowifi.sim.map.MapBehaviour
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.GENUINE_BSSID
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.SSID
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.TWIN_BSSID
import org.junit.Test
import java.time.Duration
import java.time.Instant

/**
 * Catalogue 9.4: what time and the app's lifecycle do to verdicts and saved
 * answers, including the freshness gaps the thesis discusses (a revoked
 * registration, a replayed map).
 */
class LifecycleAcceptanceTest {

    @Test
    fun `T1 after a restart the verdicts and the saved answer are still there, no warning again`() = acceptance {
        given { airport().s1Clone() }
        whenUser {
            opensApp()
            tapsNetwork(SSID, GENUINE_BSSID)
            disconnects()
            tapsNetwork(SSID, TWIN_BSSID)
            restartsApp()
        }
        then {
            // The store keeps the latest verdict per SSID (the twin's), not one per access point.
            inApp { checks.map { it.result.state } } shouldBe listOf(CONFLICT)
            expect("saved answer kept", inApp { savedLookup } != null)
            warningShown shouldBe false
        }
    }

    @Test
    fun `T2 a revoked registration is still used from a saved answer for up to 2 h while the map is unreachable`() = acceptance {
        lateinit var airport: Airport
        given { airport = airport() }
        whenUser {
            opensApp()
            mapChanges { revoke(airport.registration) }
            map.behaviour = MapBehaviour.Unreachable
            timePasses(Duration.ofMinutes(90))
            tapsNetwork(SSID, GENUINE_BSSID)
            disconnects()
            timePasses(Duration.ofMinutes(31))
            tapsNetwork(SSID, GENUINE_BSSID)
        }
        then {
            val (within, after) = recording.episodes.flatMap { it.checks }
            // The window the thesis must state: revocation reaches a device only through a live answer.
            within.result.state shouldBe VERIFIED
            expect("judged with the saved answer", within.result.savedAt != null)
            after.result.state shouldBe UNREACHABLE
        }
    }

    @Test
    fun `T3 a replayed old map is accepted - the revoked registration still verifies (known gap)`() = onBothDevices {
        lateinit var airport: Airport
        given { airport = airport() }
        whenUser {
            opensApp()
            tapsNetwork(SSID, GENUINE_BSSID) // the map's first release is now out
            disconnects()
            mapChanges { revoke(airport.registration); release() }
            map.behaviour = MapBehaviour.Replay(0)
            timePasses(Duration.ofHours(3)) // no saved answer left
            tapsNetwork(SSID, GENUINE_BSSID)
        }
        then {
            // Accepted: nothing bounds the age of a validly signed map head (Table 6.3, "Accepted (known gap)").
            verdict shouldBe VERIFIED
            expect("from a live (replayed) answer", !usedSavedAnswer)
        }
    }

    @Test
    fun `T4 clearing saved data forgets answers, verdicts and history`() = acceptance {
        given { airport().s1Clone() }
        whenUser {
            opensApp()
            tapsNetwork(SSID, TWIN_BSSID)
            clearsSavedData()
        }
        then {
            inApp { checks } shouldBe emptyList()
            inApp { current } shouldBe null
            inApp { savedLookup } shouldBe null
            inApp { certLookup } shouldBe null
            world.verdicts.all() shouldBe emptyList()
            world.registrationCache.lookup() shouldBe null
        }
    }

    @Test
    fun `T5 a registration that expires is no longer used, even from a saved answer`() = onBothDevices {
        given { Airport(this, validUntil = START.plus(Duration.ofMinutes(60))) }
        whenUser {
            opensApp()
            tapsNetwork(SSID, GENUINE_BSSID)
            disconnects()
            map.behaviour = MapBehaviour.Unreachable
            timePasses(Duration.ofMinutes(61))
            tapsNetwork(SSID, GENUINE_BSSID)
        }
        then {
            val (before, after) = recording.episodes.flatMap { it.checks }
            before.result.state shouldBe VERIFIED
            after.result.state shouldBe UNVERIFIED
            warningShown shouldBe false
        }
    }

    private companion object {
        val START: Instant = Instant.parse("2026-12-15T12:00:00Z")
    }
}
