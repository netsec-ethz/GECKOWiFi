package com.thesis.geckowifi.network

import android.net.Network
import okhttp3.Dns
import okhttp3.OkHttpClient
import java.net.InetAddress
import javax.net.SocketFactory

/**
 * A way out of the device: where sockets are opened and how names are
 * resolved. Every request the app makes about a network under evaluation must
 * go over a specific route (the joined WiFi, the onboarding session,
 * cellular), never the default one, so the code passes routes around instead
 * of relying on the device's default network.
 *
 * On a device a route is an [android.net.Network] ([AndroidRoute]). Tests
 * provide their own, which lets them serve simulated networks in-process and
 * see which route each request took.
 */
interface Route {
    val socketFactory: SocketFactory

    /** Resolves [hostname] over this route (not the default network's DNS). */
    fun lookup(hostname: String): List<InetAddress>
}

/** A route over an Android [Network]. Equal when the networks are. */
data class AndroidRoute(val network: Network) : Route {
    override val socketFactory: SocketFactory get() = network.socketFactory
    override fun lookup(hostname: String): List<InetAddress> = network.getAllByName(hostname).toList()
    override fun toString(): String = network.toString()
}

/**
 * Binds the client to [route]: sockets and DNS. The socket factory alone
 * would still resolve hostnames over the default network.
 */
fun OkHttpClient.Builder.boundTo(route: Route): OkHttpClient.Builder =
    socketFactory(route.socketFactory).dns(object : Dns {
        override fun lookup(hostname: String) = route.lookup(hostname)
    })
