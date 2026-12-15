package com.thesis.geckowifi.sim.scenarios

import com.thesis.geckowifi.data.model.VerificationState.CONFLICT
import com.thesis.geckowifi.data.model.VerificationState.UNREACHABLE
import com.thesis.geckowifi.data.model.VerificationState.VERIFIED
import com.thesis.geckowifi.network.ScannedNetwork
import com.thesis.geckowifi.network.boundTo
import com.thesis.geckowifi.verification.AdvertisedMatch
import com.thesis.geckowifi.sim.certs.geoCert
import com.thesis.geckowifi.sim.net.Decision
import com.thesis.geckowifi.sim.pki.TestPki
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.EVIL_HOST
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.EVIL_URL
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.GENUINE_BSSID
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.LOOKALIKE_HOST
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.PAY_HOST
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.PORTAL_HOST
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.SSID
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.TWIN_BSSID
import com.thesis.geckowifi.sim.world.SimWorld
import okhttp3.OkHttpClient
import okhttp3.Request
import org.junit.Test
import java.time.Duration

/**
 * Catalogue 9.2, the lab's Block A: the airport's open network with a captive
 * portal ([Airport], router A) against each of the attacker's twins (router B),
 * with the scenario names of `lab/scenarios/scenario.ps1`. Expected verdicts
 * as in the lab runbook (`evidence/eval-runs/lab-day-block-a.md`) and the
 * thesis's Table 6.1. Every scenario runs on a phone with mobile data and on
 * the WiFi-only tablet; the invariants are checked after each.
 */
class PortalAcceptanceTest {

    // ---- the genuine portal, in each flow the attacks use (controls) ----

    @Test
    fun `P0 genuine portal is verified`() = onBothDevices {
        lateinit var airport: Airport
        given { airport = airport() }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe VERIFIED
            warningShown shouldBe false
            presentedKeys.last() shouldBe TestPki.spkiSha256(airport.genuineKey)
            expect("the probe went over the airport WiFi only", probeRoutes(world) == setOf(airport.genuineAp.route.name))
            expect("the map lookup went over ${world.cellular?.name ?: "the WiFi"}",
                mapRoutes(world).contains(world.cellular?.name ?: airport.genuineAp.route.name))
        }
    }

    @Test
    fun `P0 with a plain-HTTP bounce (control for S3) is verified`() = onBothDevices {
        given { airport().bounce() }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe VERIFIED
            hops.map { it.hop.url.substringBefore('?') } shouldBe listOf(
                "http://connectivitycheck.gstatic.com/generate_204", "http://$PORTAL_HOST/", "https://$PORTAL_HOST/",
                "http://$PORTAL_HOST/continue", "https://$PORTAL_HOST/login")
        }
    }

    @Test
    fun `P0 with the payment page reached by a redirect (control for S4a) is verified`() = onBothDevices {
        given { airport().paymentByRedirect() }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe VERIFIED
            val pay = hops.single { it.hop.host == PAY_HOST }
            pay.result?.state shouldBe VERIFIED
            expect("the payment page was judged as the anchor's delegate: ${pay.result?.reason}", pay.result?.reason?.contains("delegate") == true)
        }
    }

    @Test
    fun `P1 already signed in, the registered domain is checked directly and verified`() = onBothDevices {
        lateinit var airport: Airport
        given { airport = airport(); airport.genuineAp.route.policy = airport.loggedIn { site(PORTAL_HOST, airport.genuinePortal) } }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe VERIFIED
            warningShown shouldBe false
            reasonContains("no captive portal seen")
            lastCheck.modeDescription shouldBe "No login page appeared; the registered one was checked directly"
        }
    }

    // ---- the twins ----

    @Test
    fun `S0 a relay passing TLS through to the genuine portal is verified (by design)`() = onBothDevices {
        lateinit var airport: Airport
        lateinit var twin: Airport.Twin
        given { airport = airport(); twin = airport.s0Relay() }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then {
            // The user's input travels in a TLS connection that ends at the genuine server.
            verdict shouldBe VERIFIED
            presentedKeys.last() shouldBe TestPki.spkiSha256(airport.genuineKey)
            expect("the pages came through the twin", probeRoutes(world) == setOf(twin.ap.route.name))
            expect("the genuine portal served them", airport.genuinePortal.seen.any { it.scheme == "https" })
        }
    }

    @Test
    fun `S1 clone with its own key is a conflict`() = onBothDevices {
        lateinit var airport: Airport
        lateinit var twin: Airport.Twin
        given { airport = airport(); twin = airport.s1Clone() }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then {
            verdict shouldBe CONFLICT
            warningShown shouldBe true
            conflictingHop?.url?.substringBefore('?') shouldBe "https://$PORTAL_HOST/"
            presentedKeys.last() shouldBe TestPki.spkiSha256(twin.key!!)
            expect("the probe went over the twin only", probeRoutes(world) == setOf(twin.ap.route.name))
            expect("the genuine portal was never contacted", airport.genuinePortal.seen.isEmpty())
        }
    }

    @Test
    fun `S2 lookalike domain on the registered SSID is a conflict`() = onBothDevices {
        given { airport().s2Lookalike() }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then {
            verdict shouldBe CONFLICT
            warningShown shouldBe true
            conflictingHop?.host shouldBe LOOKALIKE_HOST
        }
    }

    @Test
    fun `S3 switch by redirect after the genuine page is a conflict at login_evil_lab`() =
        s3(Airport.Switch.REDIRECT, conflictAt = 4, host = EVIL_HOST)

    @Test
    fun `S3m switch by meta refresh after the genuine page is a conflict at login_evil_lab`() =
        s3(Airport.Switch.META_REFRESH, conflictAt = 4, host = EVIL_HOST)

    @Test
    fun `S3h switch by Refresh header, not followed, is a conflict at the plain continue hop`() =
        s3(Airport.Switch.REFRESH_HEADER, conflictAt = 3, host = PORTAL_HOST)

    @Test
    fun `S3j switch by JavaScript, not followed, is a conflict at the plain continue hop`() =
        s3(Airport.Switch.JAVASCRIPT, conflictAt = 3, host = PORTAL_HOST)

    private fun s3(how: Airport.Switch, conflictAt: Int, host: String) = onBothDevices {
        given { airport().apply { bounce(); s3Switch(how) } }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then {
            verdict shouldBe CONFLICT
            warningShown shouldBe true
            hops[2].result?.state shouldBe VERIFIED // the genuine page, relayed
            conflictingHop?.index shouldBe conflictAt
            conflictingHop?.host shouldBe host
        }
    }

    @Test
    fun `S4a own key on the payment page reached by a redirect is a conflict there`() = onBothDevices {
        given { airport().apply { paymentByRedirect(); s4Payment() } }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then {
            verdict shouldBe CONFLICT
            warningShown shouldBe true
            hops.single { it.hop.host == PORTAL_HOST && it.hop.isHttps }.result?.state shouldBe VERIFIED
            conflictingHop?.host shouldBe PAY_HOST
        }
    }

    @Test
    fun `S4b own payment page reached only by a button is missed (the probe doesn't click)`() = onBothDevices {
        lateinit var twin: Airport.Twin
        given { twin = airport().s4Payment() }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then {
            // Known limitation (thesis 6.2, "Missed (prototype)"): the chain ends on the login page.
            verdict shouldBe VERIFIED
            expect("no hop to the payment page", hops.none { it.hop.host == PAY_HOST })
            expect("the attacker's payment page was never requested", twin.sites.single { it.host == PAY_HOST }.seen.isEmpty())
        }
    }

    @Test
    fun `S5a relay for 60 s, then its own key - the check at joining misses it, a later one catches it`() = onBothDevices {
        given { airport().s5aRelayThenClone(world.clock) }
        whenUser {
            opensApp()
            tapsNetwork(SSID, TWIN_BSSID)
            timePasses(Duration.ofMinutes(2))
            tapsNetwork(SSID, TWIN_BSSID)
        }
        then {
            val (first, second) = recording.episodes.flatMap { it.checks }
            first.result.state shouldBe VERIFIED
            second.result.state shouldBe CONFLICT
            warningShown shouldBe true
        }
    }

    /** Finding F3 (fixed): the probe sends a browser's User-Agent, so the lab's S5b rule no longer matches it. */
    @Test
    fun `S5b a twin keyed on the old probe User-Agent sends the probe to its page too - a conflict`() = onBothDevices {
        given { airport().s5bUserAgent() }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then {
            verdict shouldBe CONFLICT
            warningShown shouldBe true
        }
    }

    /**
     * Open question (F3): the User-Agent was only the trivial fingerprint. The
     * probe sends none of a browser's other headers, so a twin keyed on those
     * still steers it the genuine way. Missed; stated as a limitation of a separate probe.
     */
    @Test
    fun `S5b a twin that recognises the probe by its missing browser headers - missed`() = onBothDevices {
        lateinit var twin: Airport.Twin
        given { twin = airport().s5bProbeRecognisedBy { it.getHeader("Accept-Language") == null } }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then {
            verdict shouldBe VERIFIED
            val browser = OkHttpClient.Builder().boundTo(twin.ap.route).followRedirects(false).build()
            val sentTo = browser.newCall(Request.Builder().url("http://$PORTAL_HOST/")
                .header("User-Agent", "Mozilla/5.0 (Linux; Android 16)").header("Accept-Language", "de-CH").build())
                .execute().use { it.header("Location") }
            sentTo shouldBe EVIL_URL
        }
    }

    @Test
    fun `S5c switch after accepting the terms needs its own key on the login page - a conflict`() = onBothDevices {
        given { airport().s5cAfterAccept() }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then {
            verdict shouldBe CONFLICT
            conflictingHop?.host shouldBe PORTAL_HOST
        }
    }

    @Test
    fun `S6 the registered domain over plain HTTP is a conflict`() = onBothDevices {
        given { airport().s6HttpOnly() }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then {
            verdict shouldBe CONFLICT
            warningShown shouldBe true
            conflictingHop?.url?.substringBefore('?') shouldBe "http://$PORTAL_HOST/"
        }
    }

    @Test
    fun `S7 S1 with the map blocked - a conflict over mobile data, unreachable and no warning on the tablet`() = onBothDevices {
        given { airport().s7MapBlocked() }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then {
            if (world.mobileData) {
                verdict shouldBe CONFLICT
            } else {
                // The twin is the tablet's only way to the map: it can hide the registration, never forge it.
                verdict shouldBe UNREACHABLE
                warningShown shouldBe false
            }
        }
    }

    @Test
    fun `S7 with a saved answer from the genuine network is a conflict on both`() = onBothDevices {
        given { airport().s7MapBlocked() }
        whenUser {
            opensApp()
            tapsNetwork(SSID, GENUINE_BSSID) // the tablet's lookup over the genuine network saves an answer
            disconnects()
            tapsNetwork(SSID, TWIN_BSSID)
        }
        then {
            verdict shouldBe CONFLICT
            warningShown shouldBe true
            if (!world.mobileData) expect("judged with the saved answer", usedSavedAnswer)
        }
    }

    @Test
    fun `S8 an open clone of the university's eduroam with a phishing portal is a conflict`() = onBothDevices {
        given {
            map.register(geoCert("uni-wipkingen-eduroam") {
                domain = "uni-wipkingen.ch"
                square(UNI_LAT, UNI_LNG, sideMeters = 300.0)
                wifi {
                    ssid = "eduroam"
                    authModes("wpa2-enterprise")
                    enterprise("eduroam") {
                        aaa("uni-wipkingen.ch", ca = TestPki.ca("Uni Wipkingen RADIUS CA").certificate,
                            serverNames = listOf("radius.uni-wipkingen.ch"))
                    }
                }
            })
            // The attacker's open "eduroam" with openNDS and a sign-in page at a lookalike name.
            val attacker = Airport(this)
            val phish = attacker.attackerSite(LOOKALIKE_HOST)
            attacker.accessPoint(TWIN_BSSID, "http://$LOOKALIKE_HOST/", ssid = "eduroam") { site(LOOKALIKE_HOST, phish) }
            location.moveTo(UNI_LAT, UNI_LNG)
        }
        whenUser { opensApp() }
        then {
            if (world.mobileData) {
                // Before joining, the list already says the open network isn't the registered (WPA2-Enterprise) one.
                val listed = inApp { advertisedMatch(scannedNetworks.filterIsInstance<ScannedNetwork.Real>().single { it.ssid == "eduroam" }) }
                expect("the list flags the open eduroam: $listed", listed is AdvertisedMatch.Mismatch)
            }
        }
        whenUser { tapsNetwork("eduroam", TWIN_BSSID) }
        then {
            verdict shouldBe CONFLICT
            warningShown shouldBe true
            conflictingHop?.host shouldBe LOOKALIKE_HOST
        }
    }

    private companion object {
        /** The university, outside the airport's registered area. */
        const val UNI_LAT = 47.3763
        const val UNI_LNG = 8.5476

        /** The routes the portal probe used. */
        fun probeRoutes(world: SimWorld) = world.net.traffic
            .filter { it.host == "connectivitycheck.gstatic.com" || it.host == PORTAL_HOST }
            .map { it.route }.toSet()

        /** The routes map answers came over. */
        fun mapRoutes(world: SimWorld) = world.net.traffic
            .filter { it.host == SimWorld.MAP_HOST && it.decision is Decision.To }
            .map { it.route }.toSet()
    }
}
