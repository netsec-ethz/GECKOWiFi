package com.thesis.geckowifi.data.remote

import com.thesis.geckowifi.BuildConfig
import com.thesis.geckowifi.enterprise.RealmRecordClient
import com.thesis.geckowifi.network.Route
import okhttp3.OkHttpClient
import java.security.PublicKey

/**
 * The map server the app talks to: where it is, and the key every answer must
 * verify against. Clients for it are made here, so one place decides both;
 * the build's server by default, a simulated one in tests.
 */
class MapServer(
    val baseUrl: String = BuildConfig.GEOPKI_URL,
    val publicKey: () -> PublicKey = { PinnedServerKey.publicKey }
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
            network = route,
            fallbackClient = if (route != null && fallbackToDefault) OkHttpClient() else null,
            publicKey = publicKey
        )

    /** A realm-record client bound to [route] (null: the default route), without fallback. */
    fun realmClient(route: Route?): RealmRecordClient =
        RealmRecordClient(baseUrl = baseUrl, network = route, publicKey = publicKey)
}
