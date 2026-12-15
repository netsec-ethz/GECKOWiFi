package com.thesis.geckowifi.sim.net

import okhttp3.mockwebserver.MockWebServer

/** A server in the test process: something a connection can end up at. */
class Endpoint(val name: String, private val port: () -> Int) {
    val localPort: Int get() = port()
    override fun toString() = name
}

/** [this] server as an [Endpoint] named [name]. */
fun MockWebServer.endpoint(name: String): Endpoint = Endpoint(name) { port }

/** What a route does with one connection attempt. */
sealed interface Decision {
    /** Connected to [endpoint]. */
    data class To(val endpoint: Endpoint) : Decision

    /** Connection refused (a firewall's RST, or nothing listening). */
    data object Refused : Decision

    /** No answer: the connection times out (immediately, in the simulation). */
    data object TimedOut : Decision

    /** The name doesn't resolve on this route. */
    data object NoSuchHost : Decision
}

/**
 * What a route lets through, and to where. Rules are tried in order; the first
 * one matching the host and port decides. A rule without a target sends the
 * connection to the host's own server in the [VirtualNetwork] (or
 * [Decision.NoSuchHost] if the network has none there).
 *
 * ```
 * policy {
 *     allow("map.gecko.test")                         // its real server
 *     send("login.airport.test", to = attackerPortal) // DNS spoofed
 *     send("*", port = 80, to = interceptor)          // every HTTP request intercepted
 *     otherwise(Decision.Refused)                      // walled garden
 * }
 * ```
 */
class RoutePolicy private constructor(
    private val rules: List<Rule>,
    private val fallback: Action
) {
    private sealed interface Action {
        data object Own : Action
        data class Fixed(val decision: Decision) : Action
    }

    private class Rule(val host: String, val port: Int?, val action: Action) {
        fun matches(h: String, p: Int?) =
            (host == "*" || host.equals(h, ignoreCase = true) || (host.startsWith("*.") && h.endsWith(host.substring(1), ignoreCase = true))) &&
                (port == null || p == null || port == p)
    }

    /** The decision for connecting to [host]:[port] over a route with this policy in [network]. */
    fun decide(network: VirtualNetwork, host: String, port: Int): Decision {
        val action = rules.firstOrNull { it.matches(host, port) }?.action ?: fallback
        return when (action) {
            Action.Own -> network.serverOf(host, port)?.let(Decision::To) ?: Decision.NoSuchHost
            is Action.Fixed -> action.decision
        }
    }

    /** Whether [host] resolves on this route: some port of it isn't [Decision.NoSuchHost]. */
    fun resolves(network: VirtualNetwork, host: String): Boolean {
        val action = rules.firstOrNull { it.matches(host, null) }?.action ?: fallback
        return when (action) {
            Action.Own -> network.knows(host)
            is Action.Fixed -> action.decision != Decision.NoSuchHost
        }
    }

    class Builder {
        private val rules = ArrayList<Rule>()
        private var fallback: Action = Action.Fixed(Decision.Refused)

        /** [host] (or `*`, `*.domain`) reaches its own server. */
        fun allow(host: String, port: Int? = null) { rules += Rule(host, port, Action.Own) }

        /** [host] reaches [to] instead: DNS spoofing, interception, a relay. */
        fun send(host: String, port: Int? = null, to: Endpoint) { rules += Rule(host, port, Action.Fixed(Decision.To(to))) }

        /** [host] resolves but its connections are refused. */
        fun refuse(host: String, port: Int? = null) { rules += Rule(host, port, Action.Fixed(Decision.Refused)) }

        /** [host] resolves but its connections time out. */
        fun blackhole(host: String, port: Int? = null) { rules += Rule(host, port, Action.Fixed(Decision.TimedOut)) }

        /** [host] doesn't resolve. */
        fun noDns(host: String) { rules += Rule(host, null, Action.Fixed(Decision.NoSuchHost)) }

        /** For everything no rule matched; refused by default. */
        fun otherwise(decision: Decision) { fallback = Action.Fixed(decision) }

        /** Everything no rule matched reaches its own server. */
        fun otherwiseAllow() { fallback = Action.Own }

        fun build() = RoutePolicy(rules.toList(), fallback)
    }

    companion object {
        /** The whole (simulated) internet: every host reaches its own server. */
        val INTERNET: RoutePolicy = Builder().apply { otherwiseAllow() }.build()

        /** A route that's down: nothing resolves. */
        val OFFLINE: RoutePolicy = Builder().apply { otherwise(Decision.NoSuchHost) }.build()
    }
}

fun policy(block: RoutePolicy.Builder.() -> Unit): RoutePolicy = RoutePolicy.Builder().apply(block).build()
