package com.thesis.geckowifi.data.remote

import com.thesis.geckowifi.BuildConfig
import com.thesis.geckowifi.enterprise.RealmRecordClient
import com.thesis.geckowifi.network.Route
import com.thesis.geckowifi.network.boundTo
import okhttp3.OkHttpClient
import java.security.PublicKey

/**
 * The map server the app talks to: where it is, and the key every answer must
 * verify against. Clients for it are made here, so one place decides both;
 * the build's server by default, a simulated one in tests.
 */
class MapServer(
    val baseUrl: String = BuildConfig.GEOPKI_URL,
    val publicKey: () -> PublicKey = { PinnedServerKey.publicKey },
    /**
     * What "the default route" is: null on a device (whatever Android routes
     * through). Tests give a route of their simulated network, so that
     * unbound requests can be blocked or redirected too.
     */
    private val defaultRoute: Route? = null
) {
    /**
     * A lookup client bound to [route] (null: the default route). With
     * [fallbackToDefault], a failure over [route] is retried over the default
     * route (see [GeckoClient]'s `fallbackClient`); never on the onboarding
     * session, where only answers over that network count.
     */
    fun lookupClient(route: Route?, fallbackToDefault: Boolean = true): GeckoClient =
        GeckoClient(
            baseUrl = baseUrl,
            // Only a route asked for counts as the preferred network, not the default one.
            network = route,
            client = httpClient(route ?: defaultRoute),
            fallbackClient = if (route != null && fallbackToDefault) httpClient(defaultRoute) else null,
            publicKey = publicKey
        )

    /** A realm-record client bound to [route] (null: the default route), without fallback. */
    fun realmClient(route: Route?): RealmRecordClient =
        RealmRecordClient(baseUrl = baseUrl, network = route ?: defaultRoute, publicKey = publicKey)

    private fun httpClient(route: Route?): OkHttpClient =
        OkHttpClient.Builder().apply { if (route != null) boundTo(route) }.build()
}
