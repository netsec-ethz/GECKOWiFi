package com.thesis.geckowifi.sim.scenarios

import com.thesis.geckowifi.data.model.VerificationState.CONFLICT
import com.thesis.geckowifi.data.model.VerificationState.UNREACHABLE
import com.thesis.geckowifi.data.model.VerificationState.UNVERIFIED
import com.thesis.geckowifi.data.model.VerificationState.VERIFIED
import com.thesis.geckowifi.sim.certs.geoCert
import com.thesis.geckowifi.sim.map.MapBehaviour
import com.thesis.geckowifi.sim.map.SimMapServer
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.GENUINE_BSSID
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.LAT
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.LNG
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.SSID
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.TWIN_BSSID
import com.thesis.geckowifi.ui.CheckFailure
import com.thesis.geckowifi.ui.SAVED_AREA_RADIUS_METERS
import com.thesis.geckowifi.verification.LookupStatus
import org.junit.Test
import java.time.Duration
import java.time.Instant

/**
 * Catalogue 9.1: looking the place up, saved answers, and every way the map
 * server can fail or lie. The list's lookup runs on the phone (the tablet
 * has no route to the map before joining: that is L3); answers used in a
 * check run on both devices.
 */
class LookupAcceptanceTest {

    // ---- the list's lookup ----

    @Test
    fun `L1 registrations around the device are listed and saved`() = acceptance {
        given { airport() }
        whenUser { opensApp() }
        then {
            inApp { certLookup } shouldBe LookupStatus.OK
            inApp { registeredHere.map { it.wifi.ssid } } shouldBe listOf(SSID)
            recording.episodes.last().after.saved?.radiusMeters shouldBe SAVED_AREA_RADIUS_METERS
        }
    }

    @Test
    fun `L2 nothing registered here is OK and empty, not unreachable`() = acceptance {
        given { airport(); location.moveTo(FAR_LAT, FAR_LNG) }
        whenUser { opensApp() }
        then {
            inApp { certLookup } shouldBe LookupStatus.OK
            inApp { registeredHere } shouldBe emptyList()
        }
    }

    @Test
    fun `L3 map unreachable, nothing saved - unreachable, not nothing registered`() = onBothDevices {
        given { airport(); map.behaviour = MapBehaviour.Unreachable }
        whenUser { opensApp() }
        then {
            inApp { certLookup } shouldBe LookupStatus.UNREACHABLE
            inApp { registeredHere } shouldBe emptyList()
        }
    }

    @Test
    fun `L4 map unreachable, saved answer applies - shown, marked as saved`() = acceptance {
        given { airport() }
        whenUser {
            opensApp()
            map.behaviour = MapBehaviour.Unreachable
            timePasses(Duration.ofMinutes(30))
            refreshes()
        }
        then {
            inApp { certLookup } shouldBe LookupStatus.OK
            inApp { registeredHere.map { it.wifi.ssid } } shouldBe listOf(SSID)
            expect("marked as saved", inApp { registrationsSavedAt } != null)
            expect("the user is told: ${inApp { pendingNotice }}", inApp { pendingNotice }?.contains("saved") == true)
        }
    }

    @Test
    fun `L5 saved answer, device moved out of its area - not used`() = acceptance {
        given { airport() }
        whenUser {
            opensApp()
            map.behaviour = MapBehaviour.Unreachable
            deviceMovesTo(LAT + 0.01, LNG) // about 1.1 km north
            refreshes()
        }
        then { inApp { certLookup } shouldBe LookupStatus.UNREACHABLE }
    }

    @Test
    fun `L6 saved answer older than 2 h - dropped`() = acceptance {
        given { airport() }
        whenUser {
            opensApp()
            map.behaviour = MapBehaviour.Unreachable
            timePasses(Duration.ofMinutes(121))
            refreshes()
        }
        then {
            inApp { certLookup } shouldBe LookupStatus.UNREACHABLE
            inApp { savedLookup } shouldBe null
        }
    }

    @Test
    fun `L7 saved answer 1 to 2 h old, map unchanged - confirmed by the map head alone`() = acceptance {
        given { airport() }
        whenUser {
            opensApp()
            timePasses(Duration.ofMinutes(70))
            opensApp()
        }
        then {
            recording.episodes.last().mapAnswers.map { it.endpoint } shouldBe listOf(SimMapServer.Api.MAP_HEAD)
            recording.episodes.last().after.saved?.currentAt shouldBe world.clock.millis()
        }
    }

    @Test
    fun `L8 saved answer 1 to 2 h old, map changed - looked up again`() = acceptance {
        given { airport() }
        whenUser {
            opensApp()
            mapChanges { register(geoCert("cafe") { square(LAT, LNG, 100.0); wifi { ssid = "Cafe Wipkingen"; authModes("open") } }) }
            timePasses(Duration.ofMinutes(70))
            opensApp()
        }
        then {
            recording.episodes.last().mapAnswers.map { it.endpoint } shouldBe listOf(SimMapServer.Api.MAP_HEAD, SimMapServer.Api.QUERY)
            inApp { registeredHere.map { it.wifi.ssid }.toSet() } shouldBe setOf(SSID, "Cafe Wipkingen")
        }
    }

    // ---- answers that fail ----

    @Test
    fun `L9 every forged answer to the list's lookup is untrusted and never replaced by the saved one`() {
        for (forged in forgedAnswers()) acceptance {
            given { airport() }
            whenUser {
                opensApp()
                map.behaviour = forged
                refreshes()
            }
            then {
                inApp { certLookup } shouldBe LookupStatus.UNTRUSTED
                inApp { registrationsSavedAt } shouldBe null
                expect("$forged: the user is told", inApp { pendingNotice }?.contains("failed verification") == true)
            }
        }
    }

    @Test
    fun `L9 every forged answer during a check is a conflict`() {
        for (forged in forgedAnswers()) onBothDevices {
            given { airport() }
            whenUser {
                opensApp()
                map.behaviour = forged
                tapsNetwork(SSID, GENUINE_BSSID)
            }
            then {
                expect("$forged gave $verdict ($reason)", verdict == CONFLICT)
                warningShown shouldBe true
            }
        }
    }

    @Test
    fun `L10 every transport failure during a check is unreachable, no warning`() {
        for (failure in listOf(MapBehaviour.Unreachable, MapBehaviour.Http(500), MapBehaviour.Malformed, MapBehaviour.Oversized)) onBothDevices {
            given { airport(); map.behaviour = failure }
            whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
            then {
                expect("$failure gave $verdict ($reason)", verdict == UNREACHABLE)
                warningShown shouldBe false
            }
        }
    }

    // ---- the registrations in an answer ----

    @Test
    fun `L11 an expired or not yet valid registration is not used`() {
        val now = Instant.parse("2026-12-15T12:00:00Z")
        for ((from, until) in listOf(null to now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(1)) to now.plus(Duration.ofDays(400)))) onBothDevices {
            given { Airport(this, validFrom = from, validUntil = until) }
            whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
            then {
                verdict shouldBe UNVERIFIED
                warningShown shouldBe false
                inApp { registeredHere } shouldBe emptyList()
            }
        }
    }

    @Test
    fun `L12 location too imprecise - the check is refused before joining`() = onBothDevices {
        given { airport(); location.moveTo(LAT, LNG, accuracyMeters = 80f) }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe UNREACHABLE
            failure shouldBe CheckFailure.LOW_ACCURACY
            warningShown shouldBe false
            world.wifi.joins shouldBe emptyList()
        }
    }

    @Test
    fun `L13 a misleading altitude in the fix doesn't hide a registration on another floor`() = onBothDevices {
        given {
            Airport(this, altitudes = 430.0..440.0).s1Clone() // registered for the departures floor
            location.moveTo(LAT, LNG, altitude = 395.0)
        }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then { verdict shouldBe CONFLICT }
    }

    @Test
    fun `L14 a wrong believed position misses the attack, but never verifies it`() = onBothDevices {
        given {
            airport().s1Clone()
            location.moveTo(FAR_LAT, FAR_LNG) // the device believes it is elsewhere; the twin is in range
        }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then {
            verdict shouldBe UNVERIFIED
            warningShown shouldBe false
        }
    }

    @Test
    fun `L15 the narrow answer a check saved isn't used beyond its radius (regression)`() = onBothDevices {
        given { airport() }
        whenUser {
            opensApp()
            tapsNetwork(SSID, GENUINE_BSSID) // saves the check's own lookup, for its radius only
            disconnects()
            map.behaviour = MapBehaviour.Unreachable
            deviceMovesTo(LAT + 0.00135, LNG) // 150 m north, still inside the registration
            opensApp() // the app learns the new position (as on its next update)
            tapsNetwork(SSID, GENUINE_BSSID)
            disconnects()
            deviceMovesTo(LAT, LNG)
            opensApp()
            tapsNetwork(SSID, GENUINE_BSSID)
        }
        then {
            val (_, away, back) = recording.episodes.flatMap { it.checks }
            // Not silently UNVERIFIED from an answer that doesn't cover the check there.
            away.result.state shouldBe UNREACHABLE
            back.result.state shouldBe VERIFIED
            expect("back at the gate, judged with the saved answer", back.result.savedAt != null)
        }
    }

    /** Finding F4 (fixed): the list's fix is from before the walk; the check takes the newest one. */
    @Test
    fun `L16 a check judges where the device is now, not where the list last looked`() = onBothDevices {
        given {
            airport().s1Clone()
            location.moveTo(FAR_LAT, FAR_LNG)
        }
        whenUser {
            opensApp() // far away: nothing registered there
            timePasses(Duration.ofMinutes(4))
            deviceMovesTo(LAT, LNG) // walked to the gate; the list hasn't updated
            tapsNetwork(SSID, TWIN_BSSID)
        }
        then {
            verdict shouldBe CONFLICT
            lastCheck.lat shouldBe LAT
        }
    }

    private companion object {
        /** About 5 km from the airport, nothing registered. */
        const val FAR_LAT = 47.42
        const val FAR_LNG = 8.58

        /** Every answer that must fail verification on `/v1/query` (the named-tree ones come with enterprise, step 8). */
        fun forgedAnswers(): List<MapBehaviour> = listOf(
            MapBehaviour.WrongKey, MapBehaviour.WrongVersion, MapBehaviour.BrokenConsistency, MapBehaviour.TamperedTree,
            MapBehaviour.WithholdCertificate(), MapBehaviour.RelabelTypes, MapBehaviour.HideNode, MapBehaviour.DuplicateNode,
            MapBehaviour.ExtraCertificate(geoCert("intruder") { square(LAT, LNG, 50.0); wifi { ssid = "Intruder"; authModes("open") } })
        )
    }
}
