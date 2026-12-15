package com.thesis.geckowifi.sim.scenarios

import com.thesis.geckowifi.data.model.VerificationState.CONFLICT
import com.thesis.geckowifi.data.model.VerificationState.REGISTERED
import com.thesis.geckowifi.data.model.VerificationState.UNREACHABLE
import com.thesis.geckowifi.data.model.VerificationState.UNRECOGNIZED
import com.thesis.geckowifi.data.model.VerificationState.UNVERIFIED
import com.thesis.geckowifi.data.model.VerificationState.VERIFIED
import com.thesis.geckowifi.network.ScannedNetwork
import com.thesis.geckowifi.sim.certs.geoCert
import com.thesis.geckowifi.sim.net.RoutePolicy
import com.thesis.geckowifi.sim.pki.TestPki
import com.thesis.geckowifi.sim.portal.SimPortalServer.Companion.redirect
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.GENUINE_BSSID
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.LAT
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.LNG
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.PAY_HOST
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.PORTAL_HOST
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.SSID
import com.thesis.geckowifi.sim.scenarios.Airport.Companion.TWIN_BSSID
import com.thesis.geckowifi.sim.wifi.SimAccessPoint
import com.thesis.geckowifi.ui.CheckFailure
import com.thesis.geckowifi.verification.AdvertisedMatch
import org.junit.Test

/**
 * Catalogue 9.2, the rest: the app's own rules for open networks (an
 * unregistered network, a shared SSID, the advertised security type, a
 * registration without a portal), portals that break, and the session
 * (BSSID takeover, a network the device joins itself). Each on both devices.
 */
class PortalRulesTest {

    // ---- what is registered ----

    @Test
    fun `N6 an unregistered SSID with internet is unverified, no warning`() = onBothDevices {
        given {
            airport()
            accessPoint(OTHER_SSID, OTHER_BSSID, RoutePolicy.INTERNET)
        }
        whenUser { opensApp(); tapsNetwork(OTHER_SSID) }
        then {
            verdict shouldBe UNVERIFIED
            warningShown shouldBe false
        }
    }

    @Test
    fun `N6 an unregistered SSID with its own portal is unverified, no warning`() = onBothDevices {
        given {
            val airport = airport()
            val cafe = airport.attackerSite("login.cafe-wipkingen.ch")
            airport.accessPoint(OTHER_BSSID, "http://login.cafe-wipkingen.ch/", ssid = OTHER_SSID) { site(cafe.host, cafe) }
        }
        whenUser { opensApp(); tapsNetwork(OTHER_SSID) }
        then {
            verdict shouldBe UNVERIFIED
            warningShown shouldBe false
        }
    }

    @Test
    fun `P2 already signed in on a twin, the registered domain answers with another key - a conflict`() = onBothDevices {
        given {
            val airport = airport()
            val clone = airport.attackerSite(PORTAL_HOST)
            accessPoint(SSID, TWIN_BSSID, airport.loggedIn { site(PORTAL_HOST, clone) })
        }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then {
            verdict shouldBe CONFLICT
            warningShown shouldBe true
            reasonContains("no captive portal seen")
        }
    }

    @Test
    fun `P3 a lookalike portal on a shared SSID is unrecognized, no warning`() = onBothDevices {
        given { airport(ssidShared = true).s2Lookalike() }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then {
            // Another operator's network on a shared name may differ legitimately.
            verdict shouldBe UNRECOGNIZED
            warningShown shouldBe false
        }
    }

    @Test
    fun `P4 an open network on an SSID registered as WPA2-Personal is flagged in the list and a conflict`() = onBothDevices {
        given {
            map.register(lounge(authMode = "wpa2-personal", withPortal = false))
            location.moveTo(LAT, LNG)
            accessPoint(LOUNGE_SSID, TWIN_BSSID, RoutePolicy.INTERNET)
        }
        whenUser { opensApp() }
        then {
            if (world.mobileData) {
                val listed = inApp { advertisedMatch(scannedNetworks.filterIsInstance<ScannedNetwork.Real>().single { it.ssid == LOUNGE_SSID }) }
                expect("the list flags the open network: $listed", listed is AdvertisedMatch.Mismatch)
            }
        }
        whenUser { tapsNetwork(LOUNGE_SSID) }
        then {
            verdict shouldBe CONFLICT
            warningShown shouldBe true
            reasonContains("advertises")
        }
    }

    @Test
    fun `P5 an open SSID registered without a portal, no portal seen, is registered`() = onBothDevices {
        given {
            map.register(lounge(authMode = "open", withPortal = false))
            location.moveTo(LAT, LNG)
            accessPoint(LOUNGE_SSID, GENUINE_BSSID, RoutePolicy.INTERNET)
        }
        whenUser { opensApp(); tapsNetwork(LOUNGE_SSID) }
        then {
            // Nothing to compare but the security type, which fits: no more than "registered".
            verdict shouldBe REGISTERED
            warningShown shouldBe false
        }
    }

    // ---- portals that break ----

    @Test
    fun `P6 a redirect loop is unreachable (portal failed), no warning`() = onBothDevices {
        given { airport().genuinePortal.onHttp = { redirect("http://$PORTAL_HOST/loop") } }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe UNREACHABLE
            failure shouldBe CheckFailure.PORTAL_FAILED
            warningShown shouldBe false
        }
    }

    /**
     * Finding F2 (fixed): a refused HTTPS connection on the registered domain
     * used to be judged as "no key presented", a CONFLICT and a false alarm
     * for a broken genuine portal. Nothing answered, so no browser can load it either.
     */
    @Test
    fun `P7 the registered portal's HTTPS refused is unreachable (portal failed), no warning`() = onBothDevices {
        given {
            val airport = airport()
            airport.accessPoint(BROKEN_BSSID, Airport.PORTAL_URL) {
                send(PORTAL_HOST, port = 80, to = airport.genuinePortal.httpEndpoint)
                refuse(PORTAL_HOST, port = 443)
            }
        }
        whenUser { opensApp(); tapsNetwork(SSID, BROKEN_BSSID) }
        then {
            verdict shouldBe UNREACHABLE
            failure shouldBe CheckFailure.PORTAL_FAILED
            warningShown shouldBe false
        }
    }

    /** Something answered but no key came (here: a timeout): still judged as "no key presented". */
    @Test
    fun `P7 the registered portal's HTTPS timing out is still a conflict`() = onBothDevices {
        given {
            val airport = airport()
            airport.accessPoint(BROKEN_BSSID, Airport.PORTAL_URL) {
                send(PORTAL_HOST, port = 80, to = airport.genuinePortal.httpEndpoint)
                blackhole(PORTAL_HOST, port = 443)
            }
        }
        whenUser { opensApp(); tapsNetwork(SSID, BROKEN_BSSID) }
        then {
            verdict shouldBe CONFLICT
            conflictingHop?.url?.substringBefore('?') shouldBe "https://$PORTAL_HOST/"
        }
    }

    @Test
    fun `P7 the portal not answering at all (before any HTTPS) is unreachable (portal failed), no warning`() = onBothDevices {
        given { airport().accessPoint(BROKEN_BSSID, Airport.PORTAL_URL) { refuse(PORTAL_HOST) } }
        whenUser { opensApp(); tapsNetwork(SSID, BROKEN_BSSID) }
        then {
            verdict shouldBe UNREACHABLE
            failure shouldBe CheckFailure.PORTAL_FAILED
            warningShown shouldBe false
        }
    }

    @Test
    fun `P8 a wrong key before the chain breaks is still a conflict`() = onBothDevices {
        given {
            val airport = airport()
            val clone = airport.attackerSite(PORTAL_HOST).apply { onHttps = { redirect("https://$PAY_HOST/checkout") } }
            airport.accessPoint(TWIN_BSSID, Airport.PORTAL_URL) {
                site(PORTAL_HOST, clone)
                refuse(PAY_HOST)
            }
        }
        whenUser { opensApp(); tapsNetwork(SSID, TWIN_BSSID) }
        then {
            verdict shouldBe CONFLICT
            warningShown shouldBe true
            conflictingHop?.host shouldBe PORTAL_HOST
        }
    }

    @Test
    fun `P9 a join that fails is unreachable (join failed), no warning`() = onBothDevices {
        given { airport(); wifi.userAcceptsJoin = false }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe UNREACHABLE
            failure shouldBe CheckFailure.JOIN_FAILED
            warningShown shouldBe false
        }
    }

    // ---- the session ----

    @Test
    fun `P10 an attacker taking over a verified BSSID is a conflict on the next check`() = onBothDevices {
        lateinit var airport: Airport
        given { airport = airport() }
        whenUser {
            opensApp()
            tapsNetwork(SSID, GENUINE_BSSID)
            disconnects()
            // The attacker's AP now answers as aa:bb:cc:00:00:01.
            val twin = airport.s1Clone(bssid = "aa:bb:cc:00:00:99")
            twin.ap.inRange = false
            airport.genuineAp.route.policy = twin.ap.route.policy
            tapsNetwork(SSID, GENUINE_BSSID)
        }
        then {
            val (before, after) = recording.episodes.flatMap { it.checks }
            before.result.state shouldBe VERIFIED
            after.result.state shouldBe CONFLICT
            warningShown shouldBe true
        }
    }

    @Test
    fun `P10 the same takeover while signed in (no portal, the domain checked directly) is a conflict too`() = onBothDevices {
        lateinit var airport: Airport
        given { airport = airport(); airport.genuineAp.route.policy = airport.loggedIn { site(PORTAL_HOST, airport.genuinePortal) } }
        whenUser {
            opensApp()
            tapsNetwork(SSID, GENUINE_BSSID)
            disconnects()
            // The attacker's AP, also past its login, now answers as aa:bb:cc:00:00:01: a cached verdict would say VERIFIED.
            val clone = airport.attackerSite(PORTAL_HOST)
            airport.genuineAp.route.policy = airport.loggedIn { site(PORTAL_HOST, clone) }
            tapsNetwork(SSID, GENUINE_BSSID)
        }
        then {
            val (before, after) = recording.episodes.flatMap { it.checks }
            before.result.state shouldBe VERIFIED
            after.result.state shouldBe CONFLICT
        }
    }

    @Test
    fun `P11 a password network the device joined itself is checked - genuine verified, clone a conflict`() = onBothDevices {
        lateinit var genuine: SimAccessPoint
        lateinit var clone: SimAccessPoint
        given {
            val loungeKey = TestPki.server(LOUNGE_PORTAL)
            map.register(lounge(authMode = "wpa2-personal", withPortal = true, portalKey = loungeKey))
            location.moveTo(LAT, LNG)
            val helper = Airport(this)
            val genuinePortal = portal("lounge portal", LOUNGE_PORTAL, loungeKey)
            genuine = helper.accessPoint(GENUINE_BSSID_LOUNGE, "http://$LOUNGE_PORTAL/", ssid = LOUNGE_SSID, capabilities = PSK) {
                site(LOUNGE_PORTAL, genuinePortal)
            }
            val attacker = helper.attackerSite(LOUNGE_PORTAL)
            clone = helper.accessPoint(TWIN_BSSID_LOUNGE, "http://$LOUNGE_PORTAL/", ssid = LOUNGE_SSID, capabilities = PSK) {
                site(LOUNGE_PORTAL, attacker)
            }
            if (!mobileData) {
                // The tablet's lookup needs a network: at home, earlier.
                val home = accessPoint("Home", "aa:bb:cc:00:00:77", RoutePolicy.INTERNET)
                wifi.deviceJoins(home)
            }
        }
        whenUser {
            if (mobileData) opensApp() else { opensApp(); refreshes(); deviceLeaves() }
            deviceJoins(genuine)
            deviceLeaves()
            deviceJoins(clone)
        }
        then {
            val (first, second) = recording.episodes.flatMap { it.checks }.filter { it.ssid == LOUNGE_SSID }
            first.result.state shouldBe VERIFIED
            second.result.state shouldBe CONFLICT
            warningShown shouldBe true
        }
    }

    /** Finding F1 (fixed): the check waits for the lookup after the join instead of being skipped. */
    @Test
    fun `P11 on the tablet without any saved answer, a password network it joins is checked after the lookup`() = acceptance(mobileData = false) {
        lateinit var clone: SimAccessPoint
        given {
            val loungeKey = TestPki.server(LOUNGE_PORTAL)
            map.register(lounge(authMode = "wpa2-personal", withPortal = true, portalKey = loungeKey))
            location.moveTo(LAT, LNG)
            val helper = Airport(this)
            val attacker = helper.attackerSite(LOUNGE_PORTAL)
            clone = helper.accessPoint(TWIN_BSSID_LOUNGE, "http://$LOUNGE_PORTAL/", ssid = LOUNGE_SSID, capabilities = PSK) {
                site(LOUNGE_PORTAL, attacker)
            }
        }
        whenUser { opensApp(); deviceJoins(clone) }
        then {
            recording.episodes.flatMap { it.checks }.filter { it.ssid == LOUNGE_SSID }.map { it.result.state } shouldBe listOf(CONFLICT)
            warningShown shouldBe true
        }
    }

    @Test
    fun `P11 an unregistered password network the tablet joins is not checked`() = acceptance(mobileData = false) {
        lateinit var home: SimAccessPoint
        given { airport(); home = accessPoint("Home", "aa:bb:cc:00:00:77", RoutePolicy.INTERNET, capabilities = PSK) }
        whenUser { opensApp(); deviceJoins(home) }
        then {
            expect("no check of an unregistered network", recording.episodes.flatMap { it.checks }.isEmpty())
            inApp { certLookup } shouldBe com.thesis.geckowifi.verification.LookupStatus.OK
        }
    }

    private companion object {
        const val OTHER_SSID = "GeckoOther"
        const val OTHER_BSSID = "aa:bb:cc:00:00:06"
        const val BROKEN_BSSID = "aa:bb:cc:00:00:03"
        const val LOUNGE_SSID = "Wipkingen Lounge"
        const val LOUNGE_PORTAL = "wifi.lounge-wipkingen.ch"
        const val GENUINE_BSSID_LOUNGE = "aa:bb:cc:00:01:01"
        const val TWIN_BSSID_LOUNGE = "aa:bb:cc:00:01:02"
        const val PSK = "[RSN-PSK-CCMP][ESS]"

        /** The lounge's registration at the airport: [authMode], with a portal pinned to [portalKey] if [withPortal]. */
        fun lounge(authMode: String, withPortal: Boolean, portalKey: okhttp3.tls.HeldCertificate? = null): ByteArray =
            geoCert("wipkingen-lounge") {
                domain = "lounge-wipkingen.ch"
                square(LAT, LNG, sideMeters = 200.0)
                wifi {
                    ssid = LOUNGE_SSID
                    authModes(authMode)
                    if (withPortal) portal { primary(LOUNGE_PORTAL, portalKey!!.certificate) }
                }
            }
    }
}
