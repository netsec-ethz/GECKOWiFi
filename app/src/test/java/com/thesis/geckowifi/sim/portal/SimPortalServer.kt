package com.thesis.geckowifi.sim.portal

import com.thesis.geckowifi.sim.net.Endpoint
import com.thesis.geckowifi.sim.net.VirtualNetwork
import com.thesis.geckowifi.sim.net.endpoint
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import java.io.Closeable
import java.security.cert.X509Certificate
import java.util.concurrent.CopyOnWriteArrayList

/**
 * A captive portal site in the test process, after the lab's Go portal
 * (`portal/server.go`): a plain-HTTP server and an HTTPS server for [host],
 * the HTTPS one presenting [certificate]. Which key it presents is what the
 * app judges; the CA doesn't matter (the probe accepts any certificate).
 *
 * Default behaviour is the genuine flow:
 * - `http://host/...` → 302 to `https://host/...` (upgrade, same path and query)
 * - `https://host/` or `/login` → 200, the login page
 *
 * A scenario swaps [onHttp] / [onHttps] for its own behaviour (redirects to
 * another host, meta refresh, HTTP-only page, ...). Every request is in [seen].
 */
class SimPortalServer(
    val name: String,
    val host: String,
    val certificate: HeldCertificate,
    vararg chain: X509Certificate
) : Closeable {

    data class Seen(val scheme: String, val path: String, val userAgent: String?)

    val seen: MutableList<Seen> = CopyOnWriteArrayList()

    @Volatile var onHttp: (RecordedRequest) -> MockResponse = { upgradeToHttps(it) }
    @Volatile var onHttps: (RecordedRequest) -> MockResponse = { loginPage() }

    private val http = MockWebServer().apply { dispatcher = handler("http") { onHttp(it) } }
    private val https = MockWebServer().apply {
        useHttps(HandshakeCertificates.Builder().heldCertificate(certificate, *chain).build().sslSocketFactory(), false)
        dispatcher = handler("https") { onHttps(it) }
    }

    val httpEndpoint: Endpoint get() = http.endpoint("$name (http)")
    val httpsEndpoint: Endpoint get() = https.endpoint("$name (https)")

    fun start(): SimPortalServer = apply {
        http.start()
        https.start()
    }

    /** Puts this site on [network] under [hosts] (default: its own host), ports 80 and 443. */
    fun serveOn(network: VirtualNetwork, vararg hosts: String = arrayOf(host)) {
        for (h in hosts) {
            network.host(h, httpEndpoint, port = 80)
            network.host(h, httpsEndpoint, port = 443)
        }
    }

    override fun close() {
        http.shutdown()
        https.shutdown()
    }

    /** 302 to the same URL over HTTPS, as the Go portal's `redirect_https`. */
    fun upgradeToHttps(request: RecordedRequest): MockResponse =
        redirect("https://$host${request.path ?: "/"}")

    /** The login page: the chain's last hop, a 200 with HTML. */
    fun loginPage(): MockResponse = MockResponse()
        .setHeader("Content-Type", "text/html; charset=utf-8")
        .setBody("<!doctype html><title>$name</title><form method=post action=/accept><button>Accept</button></form>")

    private fun handler(scheme: String, answer: (RecordedRequest) -> MockResponse) = object : Dispatcher() {
        override fun dispatch(request: RecordedRequest): MockResponse {
            seen += Seen(scheme, request.path.orEmpty(), request.getHeader("User-Agent"))
            return answer(request)
        }
    }

    companion object {
        fun redirect(to: String): MockResponse = MockResponse().setResponseCode(302).setHeader("Location", to)
    }
}

/**
 * openNDS on an access point (router A in the lab): answers every plain-HTTP
 * request a client sends before login with a 302 to the portal, carrying a
 * session token, whatever host it was for. Android's connectivity probe is
 * such a request, which is how the app finds the portal.
 */
class SimInterceptor(private val portalUrl: String, val name: String = "openNDS") : Closeable {
    private val server = MockWebServer().apply {
        dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest) =
                SimPortalServer.redirect("$portalUrl?tok=${TOKEN}&redir=${request.requestUrl}")
        }
    }
    val endpoint: Endpoint get() = server.endpoint(name)
    fun start(): SimInterceptor = apply { server.start() }
    override fun close() = server.shutdown()

    private companion object {
        const val TOKEN = "5e1f0c2a"
    }
}

/**
 * The real internet's answer to Android's connectivity check
 * (`connectivitycheck.gstatic.com/generate_204`): 204, i.e. "no portal".
 */
class SimConnectivityCheck : Closeable {
    private val server = MockWebServer().apply {
        dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest) = MockResponse().setResponseCode(204)
        }
    }
    val endpoint: Endpoint get() = server.endpoint("connectivity check")
    fun start(): SimConnectivityCheck = apply { server.start() }
    override fun close() = server.shutdown()

    companion object {
        const val HOST = "connectivitycheck.gstatic.com"
    }
}
