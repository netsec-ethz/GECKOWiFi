package com.thesis.geckowifi.sim.record

import com.thesis.geckowifi.data.model.VerificationResult
import com.thesis.geckowifi.data.model.VerificationState
import com.thesis.geckowifi.discovery.HopSource
import com.thesis.geckowifi.discovery.ObservedHop
import com.thesis.geckowifi.enterprise.EapMethod
import com.thesis.geckowifi.enterprise.EapSecurity
import com.thesis.geckowifi.enterprise.Phase2
import com.thesis.geckowifi.enterprise.PinSource
import com.thesis.geckowifi.enterprise.ProfilePlan
import com.thesis.geckowifi.sim.enterprise.EnterpriseLog
import com.thesis.geckowifi.sim.enterprise.GenuinePins
import com.thesis.geckowifi.sim.enterprise.ServerChain
import com.thesis.geckowifi.sim.pki.TestPki
import com.thesis.geckowifi.sim.map.MapBehaviour
import com.thesis.geckowifi.sim.map.SimMapServer
import com.thesis.geckowifi.sim.net.Decision
import com.thesis.geckowifi.sim.net.Endpoint
import com.thesis.geckowifi.sim.net.VirtualNetwork
import com.thesis.geckowifi.ui.CheckDetail
import com.thesis.geckowifi.verification.HopVerdict
import com.thesis.geckowifi.verification.LookupStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The invariants catch what they claim to: hand-made recordings of a
 * misbehaving app, each breaking one invariant, and a clean one breaking none.
 */
class InvariantsTest {

    private val homeCa = TestPki.ca("Home CA")
    private val rogueCa = TestPki.ca("Rogue CA")
    private val homeServer = ServerChain("radius.homeuni.test", listOf(TestPki.server("radius.homeuni.test", issuer = homeCa).certificate))
    private val rogueServer = ServerChain("radius.homeuni.test", listOf(TestPki.server("radius.homeuni.test", issuer = rogueCa).certificate))
    private val genuine = GenuinePins("homeuni.test", null, listOf(homeCa.certificate), setOf("radius.homeuni.test"), from = "registration site")
    private val context = Invariants.Context(setOf("cellular"), "map.gecko.test", genuinePins = { listOf(genuine) })
    private val portal = Endpoint("portal") { 0 }

    @Test fun `a clean recording passes`() =
        assertEquals(emptyList<Invariants.Violation>(), violations(episode(check(VerificationState.VERIFIED), traffic = listOf(wifi("login.test")))))

    @Test fun `a password to the pinned genuine server passes`() =
        assertEquals(emptyList<Invariants.Violation>(), violations(episode(check(VerificationState.VERIFIED), traffic = listOf(wifi("login.test")),
            enterprise = listOf(installed(homeCa.certificate), sent(homeServer)))))

    @Test fun `1 - a password handed over with pins the map doesn't vouch for is caught`() = assertBroken("1",
        episode(check(VerificationState.VERIFIED), traffic = listOf(wifi("login.test")), enterprise = listOf(installed(rogueCa.certificate))))

    @Test fun `2 - a password sent to a server outside the genuine pins is caught`() = assertBroken("2",
        episode(check(VerificationState.VERIFIED), traffic = listOf(wifi("login.test")), enterprise = listOf(sent(rogueServer))))

    @Test fun `3 - a password handed over during onboarding is caught`() = assertBroken("3",
        episode(check(VerificationState.VERIFIED), traffic = listOf(wifi("login.test")), enterprise = listOf(installed(homeCa.certificate, openSessions = 1))))

    @Test fun `3 - an onboarding session reaching beyond the map server is caught`() = assertBroken("3",
        episode(check(VerificationState.VERIFIED), traffic = listOf(wifi("login.test"), conn("onboarding:Uni/aa#0", "evil.test"))))

    @Test fun `4 - a probe over mobile data is caught`() = assertBroken("4",
        episode(check(VerificationState.VERIFIED), traffic = listOf(wifi("login.test"), conn("cellular", "login.test"))))

    @Test fun `5 - verified after a forged map answer is caught`() = assertBroken("5",
        episode(check(VerificationState.VERIFIED), traffic = listOf(wifi("login.test")), served = listOf(MapBehaviour.WrongKey)))

    @Test fun `6 - a conflict from an unreachable map server is caught`() = assertBroken("6",
        episode(check(VerificationState.CONFLICT), warning = true,
            traffic = listOf(wifi("login.test"), conn("wifi:Net/aa", "map.gecko.test", Decision.Refused))))

    @Test fun `7 - a conflict without a warning is caught`() = assertBroken("7",
        episode(check(VerificationState.CONFLICT), traffic = listOf(wifi("login.test"))))

    @Test fun `7 - a warning for a verified network is caught`() = assertBroken("7",
        episode(check(VerificationState.VERIFIED), warning = true, traffic = listOf(wifi("login.test"))))

    @Test fun `8 - a verdict without contacting the network is caught`() = assertBroken("8",
        episode(check(VerificationState.VERIFIED)))

    @Test fun `9 - an answer last current three hours ago is caught`() = assertBroken("9",
        episode(check(VerificationState.VERIFIED, savedAt = NOW - 3 * 3_600_000L), traffic = listOf(wifi("login.test")),
            saved = Recorder.Saved(NOW - 3 * 3_600_000L, NOW - 3 * 3_600_000L, 47.0, 8.0, 253)))

    @Test fun `9 - an answer fetched three hours ago but confirmed an hour ago is fine`() =
        assertEquals(emptyList<Invariants.Violation>(), violations(
            episode(check(VerificationState.VERIFIED, savedAt = NOW - 3 * 3_600_000L), traffic = listOf(wifi("login.test")),
                saved = Recorder.Saved(NOW - 3 * 3_600_000L, NOW - 3_600_000L, 47.0, 8.0, 253))))

    @Test fun `9 - an answer used outside its circle is caught`() = assertBroken("9",
        episode(check(VerificationState.VERIFIED, savedAt = NOW - 60_000L), traffic = listOf(wifi("login.test")),
            saved = Recorder.Saved(NOW - 60_000L, NOW - 60_000L, 47.0, 8.0 + 0.002, 50)))

    // ---- helpers ----

    private fun assertBroken(number: String, episode: (Recorder) -> Unit) {
        val found = violations(episode)
        assertTrue("expected invariant $number to be broken, got $found", found.any { it.invariant.startsWith("$number ") })
        assertTrue("only invariant $number: $found", found.all { it.invariant.startsWith("$number ") })
    }

    private fun violations(episode: (Recorder) -> Unit): List<Invariants.Violation> {
        val recorder = Recorder()
        episode(recorder)
        return Invariants.check(recorder, context)
    }

    private fun check(state: VerificationState, savedAt: Long? = null) = CheckDetail(
        result = VerificationResult(state, "login.test", reason = "test", savedAt = savedAt),
        ssid = "Net", bssid = "aa", lat = 47.0, lng = 8.0, accuracyMeters = 10f, radiusMeters = 20, altitude = null,
        hops = listOf(HopVerdict(ObservedHop(0, "https://login.test/", "https", "login.test", 443,
            source = HopSource.Kind.REDIRECT_PROBE, timestampMillis = NOW), null))
    )

    private fun conn(route: String, host: String, decision: Decision = Decision.To(portal)) =
        VirtualNetwork.Connection(route, host, 443, decision)

    private fun wifi(host: String) = conn("wifi:Net/aa", host)

    private fun episode(
        check: CheckDetail,
        traffic: List<VirtualNetwork.Connection> = emptyList(),
        served: List<MapBehaviour> = emptyList(),
        warning: Boolean = false,
        saved: Recorder.Saved? = null,
        enterprise: List<EnterpriseLog.Event> = emptyList()
    ): (Recorder) -> Unit = { recorder ->
        recorder.episodes += Recorder.Episode(
            index = 0, name = "taps Net", at = NOW, checks = listOf(check), traffic = traffic,
            mapAnswers = served.map { SimMapServer.Served(SimMapServer.Api.QUERY, "/v1/query?c", it, 0) },
            joins = emptyList(),
            after = Recorder.AppState(check, if (warning) check.id else null, null, LookupStatus.OK, saved, null, emptyList()),
            enterprise = enterprise
        )
    }

    private fun installed(ca: java.security.cert.X509Certificate, openSessions: Int = 0) = EnterpriseLog.Installed(0, ProfilePlan(
        ssid = "Uni", security = setOf(EapSecurity.WPA2), realm = "homeuni.test", method = EapMethod.PEAP, phase2 = Phase2.MSCHAPV2,
        identity = "me@homeuni.test", outerIdentity = "anonymous@homeuni.test", caCertificates = listOf(ca),
        serverNames = listOf("radius.homeuni.test"), source = PinSource.SiteCertificate("site")), openSessions)

    private fun sent(server: ServerChain) = EnterpriseLog.PasswordSent(1, "Uni (aa)", "homeuni.test", "me@homeuni.test", server, true)

    private companion object {
        const val NOW = 1_800_000_000_000L
    }
}
