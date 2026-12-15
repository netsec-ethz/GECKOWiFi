package com.thesis.geckowifi.sim.net

import com.thesis.geckowifi.data.remote.GeckoResponse
import com.thesis.geckowifi.network.boundTo
import com.thesis.geckowifi.sim.clock.MutableClock
import com.thesis.geckowifi.sim.map.SimMapServer
import com.thesis.geckowifi.sim.pki.TestPki
import com.thesis.geckowifi.verification.CertProbe
import com.thesis.geckowifi.verification.GeoQueryEncoder
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.tls.HandshakeCertificates
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException

/**
 * The app's network code (OkHttp bound with `boundTo`, `CertProbe`'s raw
 * sockets, the map clients) reaches in-process servers by hostname on the
 * standard ports, over whichever route the test gives it, and the traffic log
 * shows which route carried what.
 */
class VirtualNetworkTest {

    private val net = VirtualNetwork()
    private val clock = MutableClock()
    private val map = SimMapServer(clock)

    private val ca = TestPki.ca("Sim Root CA")
    private val genuineCert = TestPki.server("login.airport.test", issuer = ca)
    private val attackerCert = TestPki.server("login.airport.test") // self-signed
    private val genuinePortal = httpsServer(genuineCert, "genuine portal", ca.certificate)
    private val attackerPortal = httpsServer(attackerCert, "attacker portal")
    private val interceptor = MockWebServer().apply {
        dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
            override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest) =
                MockResponse().setResponseCode(302).setHeader("Location", "http://login.airport.test/?tok=1")
        }
    }

    @Before
    fun setUp() {
        map.start()
        listOf(genuinePortal, attackerPortal, interceptor).forEach { it.start() }
        net.host("map.gecko.test", map.endpoint)
        net.host("login.airport.test", genuinePortal.endpoint("genuine portal"), port = 443)
    }

    @After
    fun tearDown() {
        map.close()
        listOf(genuinePortal, attackerPortal, interceptor).forEach { it.shutdown() }
    }

    @Test
    fun `the map clients reach the map server by name over the route they're given`() = runBlocking {
        val cellular = net.route("cellular")
        val answer = map.mapServer(baseUrl = MAP_URL).lookupClient(cellular).queryLocation(
            GeoQueryEncoder().encodeQuery(47.3769, 8.5417, 20), 0, 32767
        )
        assertTrue("$answer", answer is GeckoResponse.Success)
        assertTrue((answer as GeckoResponse.Success).usedPreferredNetwork)
        assertEquals(listOf("cellular → map.gecko.test:1234: map server"), net.traffic.map { it.toString() })
        assertEquals(1, map.served.size)
    }

    @Test
    fun `unbound clients use the default route, and only it`() = runBlocking {
        val default = net.route("default")
        val answer = map.mapServer(defaultRoute = default, baseUrl = MAP_URL).lookupClient(null).currentMapHead()
        assertTrue("$answer", answer is com.thesis.geckowifi.data.remote.MapHeadAnswer.Current)
        assertEquals(listOf("default"), net.traffic.map { it.route })
    }

    @Test
    fun `a blocked preferred route falls back to the default route, and it shows`() = runBlocking {
        val wifi = net.route("wifi", policy { refuse("map.gecko.test") })
        val cellular = net.route("cellular")
        val answer = map.mapServer(defaultRoute = cellular, baseUrl = MAP_URL).lookupClient(wifi).queryLocation(
            GeoQueryEncoder().encodeQuery(47.3769, 8.5417, 20), 0, 32767
        )
        assertTrue("$answer", answer is GeckoResponse.Success)
        assertFalse("served over the fallback", (answer as GeckoResponse.Success).usedPreferredNetwork)
        assertEquals(listOf("wifi" to Decision.Refused), net.trafficOver("wifi").map { it.route to it.decision }.distinct())
        assertEquals("map server", net.trafficOver("cellular").single().endpoint)
    }

    @Test
    fun `without a fallback a blocked route is Unreachable`() = runBlocking {
        for (blocked in listOf(policy { refuse("map.gecko.test") }, policy { blackhole("map.gecko.test") }, RoutePolicy.OFFLINE)) {
            val onboarding = net.route("onboarding", blocked)
            val answer = map.mapServer(baseUrl = MAP_URL).lookupClient(onboarding, fallbackToDefault = false).queryLocation(
                GeoQueryEncoder().encodeQuery(47.3769, 8.5417, 20), 0, 32767
            )
            assertTrue("$blocked gave $answer", answer is GeckoResponse.Unreachable)
        }
        assertEquals(0, map.served.size)
    }

    @Test
    fun `HTTPS runs end to end with the URL's hostname`() {
        val cellular = net.route("cellular")
        val client = OkHttpClient.Builder().boundTo(cellular).trusting(ca).build()
        client.newCall(Request.Builder().url("https://login.airport.test/").build()).execute().use {
            assertEquals(200, it.code)
            assertEquals("genuine portal", it.body!!.string())
        }
        assertEquals("cellular → login.airport.test:443: genuine portal", net.traffic.single().toString())
    }

    @Test
    fun `CertProbe sees the certificate of whoever answers on that route`() {
        val probe = CertProbe()
        probe.network = net.route("wifi:genuine")
        assertEquals(TestPki.spkiSha256(genuineCert), probe.spkiHash(probe.fetchCertificate("login.airport.test")))

        // An evil twin spoofs DNS: the same name leads to the attacker's server.
        probe.network = net.route("wifi:evil twin", policy { send("login.airport.test", to = attackerPortal.endpoint("attacker portal")) })
        assertEquals(TestPki.spkiSha256(attackerCert), probe.spkiHash(probe.fetchCertificate("login.airport.test")))

        assertEquals(listOf("genuine portal", "attacker portal"), net.traffic.map { it.endpoint })
    }

    @Test
    fun `a walled garden intercepts plain HTTP to any host and blocks the rest`() {
        val captive = net.route("wifi:captive", policy {
            allow("map.gecko.test")
            allow("login.airport.test")
            send("*", port = 80, to = interceptor.endpoint("interceptor"))
        })
        val client = OkHttpClient.Builder().boundTo(captive).followRedirects(false).trusting(ca).build()

        client.newCall(Request.Builder().url("http://connectivitycheck.gstatic.com/generate_204").build()).execute().use {
            assertEquals(302, it.code)
            assertEquals("http://login.airport.test/?tok=1", it.header("Location"))
        }
        try {
            client.newCall(Request.Builder().url("https://www.example.org/").build()).execute().close()
            fail("HTTPS outside the garden must not connect")
        } catch (e: ConnectException) {
            // refused, like a real walled garden
        }
        client.newCall(Request.Builder().url("https://login.airport.test/").build()).execute().use { assertEquals(200, it.code) }

        // Opening the garden (a login) changes the same route's policy. It applies to new
        // connections only: OkHttp would reuse the pooled one to the interceptor.
        captive.policy = RoutePolicy.INTERNET
        client.connectionPool.evictAll()
        try {
            client.newCall(Request.Builder().url("http://connectivitycheck.gstatic.com/generate_204").build()).execute().close()
            fail("no server for that host in this world")
        } catch (e: UnknownHostException) {
            // the open internet of this world has no such host
        }
        assertEquals(
            listOf("interceptor", null, "genuine portal"),
            net.trafficOver("wifi:captive").take(3).map { it.endpoint }
        )
    }

    @Test
    fun `refused, timed out and unresolved fail as they would on a device`() {
        val route = net.route("odd", policy {
            refuse("a.test")
            blackhole("b.test")
            noDns("c.test")
        })
        val client = OkHttpClient.Builder().boundTo(route).retryOnConnectionFailure(false).build()
        fun fails(url: String): Exception = try {
            client.newCall(Request.Builder().url(url).build()).execute().close()
            error("$url connected")
        } catch (e: Exception) {
            e
        }
        assertTrue(fails("http://a.test/") is ConnectException)
        assertTrue(fails("http://b.test/") is SocketTimeoutException)
        assertTrue(fails("http://c.test/") is UnknownHostException)
    }

    @Test
    fun `every host has a stable fake address`() {
        val route = net.route("cellular")
        val first = route.lookup("map.gecko.test").single()
        assertEquals(first, route.lookup("MAP.gecko.test").single())
        assertEquals(10, first.address[0].toInt())
        assertEquals(77, first.address[1].toInt())
        assertTrue(first != route.lookup("login.airport.test").single())
    }

    // ---- helpers ----

    /** An HTTPS server presenting [cert] (and [chain]) that answers [body]. */
    private fun httpsServer(cert: okhttp3.tls.HeldCertificate, body: String, vararg chain: java.security.cert.X509Certificate) = MockWebServer().apply {
        useHttps(HandshakeCertificates.Builder().heldCertificate(cert, *chain).build().sslSocketFactory(), false)
        dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
            override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest) = MockResponse().setBody(body)
        }
    }

    private fun OkHttpClient.Builder.trusting(ca: okhttp3.tls.HeldCertificate): OkHttpClient.Builder {
        val trust = HandshakeCertificates.Builder().addTrustedCertificate(ca.certificate).build()
        return sslSocketFactory(trust.sslSocketFactory(), trust.trustManager)
    }

    private companion object {
        const val MAP_URL = "http://map.gecko.test:1234"
    }
}
