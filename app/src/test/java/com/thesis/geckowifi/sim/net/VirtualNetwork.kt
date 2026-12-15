package com.thesis.geckowifi.sim.net

import com.thesis.geckowifi.network.Route
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketAddress
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import javax.net.SocketFactory

/**
 * "The internet" of a simulated world: hostnames, the in-process servers
 * behind them, and the routes the app reaches them over.
 *
 * The app connects to real ports (80, 443, 1234) on hostnames; the servers
 * are MockWebServers on random local ports. A [SimRoute] gives every hostname
 * a fake, stable address (10.77.x.y) and, through its socket factory, sends
 * each connection to the local port of the server its [RoutePolicy] picks.
 * TLS still runs end to end with the hostname from the URL (SNI, certificate
 * checks), so a server must present a certificate for the name it answers.
 *
 * Every connection attempt lands in [traffic], for the invariants about which
 * route carried what.
 *
 * A policy decides at connect time: a connection that is already open (an
 * OkHttp keep-alive connection in a pool) is unaffected by a later change of
 * policy, as a TCP connection on a device outlives a portal login.
 */
class VirtualNetwork {

    /** One connection attempt. */
    data class Connection(val route: String, val host: String, val port: Int, val decision: Decision) {
        val endpoint: String? get() = (decision as? Decision.To)?.endpoint?.name
        override fun toString() = "$route → $host:$port: ${endpoint ?: decision}"
    }

    private val servers = ConcurrentHashMap<String, MutableMap<Int, Endpoint>>()
    private val addresses = ConcurrentHashMap<String, InetAddress>()
    private val hostsByAddress = ConcurrentHashMap<List<Byte>, String>()
    private val nextAddress = AtomicInteger(1)

    val traffic: MutableList<Connection> = CopyOnWriteArrayList()

    /** [host] is served by [endpoint], on [port] or (null) on every port without its own server. */
    fun host(host: String, endpoint: Endpoint, port: Int? = null) {
        servers.getOrPut(host.lowercase()) { ConcurrentHashMap() }[port ?: ANY_PORT] = endpoint
    }

    /** The server behind [host]:[port], if the network has one. */
    fun serverOf(host: String, port: Int): Endpoint? =
        servers[host.lowercase()]?.let { it[port] ?: it[ANY_PORT] }

    fun knows(host: String) = servers.containsKey(host.lowercase())

    /** A new route out of the device, e.g. "cellular" or "wifi:Airport Free". */
    fun route(name: String, policy: RoutePolicy = RoutePolicy.INTERNET) = SimRoute(name, this, policy)

    /** The connections over the route called [route]. */
    fun trafficOver(route: String) = traffic.filter { it.route == route }

    /** The fake address of [host]: stable for the network's lifetime, 10.77.0.0/16. */
    fun addressOf(host: String): InetAddress = addresses.getOrPut(host.lowercase()) {
        val n = nextAddress.getAndIncrement()
        check(n < 65_536) { "out of fake addresses" }
        val bytes = byteArrayOf(10, 77, (n shr 8).toByte(), n.toByte())
        hostsByAddress[bytes.toList()] = host.lowercase()
        InetAddress.getByAddress(host.lowercase(), bytes)
    }

    internal fun hostAt(address: InetAddress): String? = hostsByAddress[address.address.toList()]

    private companion object {
        // ConcurrentHashMap can't hold null keys.
        const val ANY_PORT = -1
    }
}

/**
 * A route of the simulated device. Its [policy] can change while the world
 * runs (a portal login opens the walled garden; a network goes down).
 */
class SimRoute(val name: String, private val network: VirtualNetwork, @Volatile var policy: RoutePolicy) : Route {

    override val socketFactory: SocketFactory = RedirectingSocketFactory()

    override fun lookup(hostname: String): List<InetAddress> {
        if (!policy.resolves(network, hostname)) {
            network.traffic += VirtualNetwork.Connection(name, hostname.lowercase(), 0, Decision.NoSuchHost)
            throw UnknownHostException("$hostname doesn't resolve on $name")
        }
        return listOf(network.addressOf(hostname))
    }

    override fun toString() = name

    private fun connect(to: SocketAddress, timeoutMs: Int, connectReal: (SocketAddress, Int) -> Unit) {
        val target = to as? InetSocketAddress ?: throw IllegalArgumentException("unsupported address $to")
        val host = target.address?.let(network::hostAt) ?: target.hostString.lowercase()
        val decision = policy.decide(network, host, target.port)
        network.traffic += VirtualNetwork.Connection(name, host, target.port, decision)
        when (decision) {
            is Decision.To -> connectReal(InetSocketAddress(InetAddress.getLoopbackAddress(), decision.endpoint.localPort), timeoutMs)
            Decision.Refused -> throw ConnectException("$host:${target.port} refused on $name")
            Decision.TimedOut -> throw SocketTimeoutException("$host:${target.port} timed out on $name")
            Decision.NoSuchHost -> throw ConnectException("$host has no server on $name")
        }
    }

    /** Sockets that connect where the route's policy says, whatever address they're given. */
    private inner class RedirectingSocketFactory : SocketFactory() {
        override fun createSocket(): Socket = RedirectingSocket()
        override fun createSocket(host: String, port: Int): Socket =
            RedirectingSocket().apply { connect(InetSocketAddress(lookup(host).first(), port)) }
        override fun createSocket(host: String, port: Int, localHost: InetAddress?, localPort: Int): Socket =
            createSocket(host, port)
        override fun createSocket(host: InetAddress, port: Int): Socket =
            RedirectingSocket().apply { connect(InetSocketAddress(host, port)) }
        override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress?, localPort: Int): Socket =
            createSocket(address, port)
    }

    private inner class RedirectingSocket : Socket() {
        override fun connect(endpoint: SocketAddress, timeout: Int) =
            connect(endpoint, timeout) { real, t -> super.connect(real, t) }
    }
}
