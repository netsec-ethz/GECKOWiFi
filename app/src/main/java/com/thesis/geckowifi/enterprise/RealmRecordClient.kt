package com.thesis.geckowifi.enterprise

import android.net.Network
import com.thesis.geckowifi.BuildConfig
import com.thesis.geckowifi.data.remote.GeckoClient
import com.thesis.geckowifi.data.remote.PinnedServerKey
import com.thesis.geckowifi.geopki.crypto.GeoPkiVerificationException
import com.thesis.geckowifi.geopki.crypto.NamedRecord
import com.thesis.geckowifi.geopki.crypto.ensureNamedConsistency
import com.thesis.geckowifi.geopki.crypto.verifyNamedResponse
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import java.security.PublicKey
import java.util.concurrent.TimeUnit
import geopki.NamedResponse as ProtoNamedResponse

/**
 * The realm records of one realm, as a verified map answer proves them: all
 * the records the map holds under ("realm", [realm]), one per federation, or
 * none. Only [verify] creates one, so holding a [RealmAnswer] means the map
 * server signed it (map version 3) and the proof matched.
 */
class RealmAnswer private constructor(
    val realm: String,
    val records: List<NamedRecord>,
    /** When the map server signed the map head the answer is proven against (epoch millis). */
    val mapHeadMillis: Long
) {
    /** The records of [federation]; a realm has at most one per federation, its slot in the map. */
    fun recordsOf(federation: String): List<NamedRecord> =
        records.filter { federationOf(it).equals(federation, ignoreCase = true) }

    /** The federations the realm has records in, for messages. */
    val federations: List<String> get() = records.mapNotNull { federationOf(it) }.distinct()

    companion object {
        const val TYPE = "realm"

        /**
         * Verifies [bytes], an answer to `GET /v1/named/realm/<realm>`: the map
         * head's signature against [publicKey], the proof, and the map head's
         * inclusion in the consistency log. Throws [GeoPkiVerificationException]
         * on any failure. Runs again on every use of a saved answer.
         */
        fun verify(bytes: ByteArray, realm: String, publicKey: PublicKey = PinnedServerKey.publicKey): RealmAnswer {
            val response = try {
                ProtoNamedResponse.ADAPTER.decode(bytes)
            } catch (e: Exception) {
                throw GeoPkiVerificationException("malformed answer: ${e.message}")
            }
            val name = realm.lowercase()
            val verified = verifyNamedResponse(response, TYPE, name, publicKey)
            ensureNamedConsistency(response, publicKey)
            return RealmAnswer(name, verified.records, verified.mapHead.mapHead.timestamp / 1_000_000L)
        }

        private fun federationOf(record: NamedRecord): String? =
            (record.payload as? kotlinx.serialization.json.JsonObject)?.get("federation")
                ?.let { it as? kotlinx.serialization.json.JsonPrimitive }?.takeIf { it.isString }?.content
    }
}

sealed interface RealmFetch {
    /** A verified answer; [bytes] as received, for saving (they are verified again on every use). */
    class Fetched(val bytes: ByteArray, val answer: RealmAnswer) : RealmFetch

    /** An answer came but didn't verify: a broken or hostile server, or something in between. */
    data class ProofFailure(val reason: String) : RealmFetch

    data class Unreachable(val cause: String) : RealmFetch
}

/**
 * Fetches a realm's records from the map server's named tree
 * (`GET /v1/named/realm/<realm>`, map version 3) and verifies them like a
 * location query: signed map head, proof, consistency. A realm without
 * records gets a verified answer too (proof of absence), so "no record" is
 * an authenticated answer, not a server's say-so.
 *
 * Bound to [network] when given, with no fallback to the default route: on
 * the onboarding session the only honest answers are "came over this
 * network" or "didn't come". Without one it uses the default route (account
 * setup, refreshing saved answers).
 */
class RealmRecordClient(
    private val baseUrl: String = BuildConfig.GEOPKI_URL,
    network: Network?,
    private val publicKey: () -> PublicKey = { PinnedServerKey.publicKey },
    private val client: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(10, TimeUnit.SECONDS)
        .apply {
            if (network != null) {
                socketFactory(network.socketFactory)
                dns(object : Dns {
                    override fun lookup(hostname: String) = network.getAllByName(hostname).toList()
                })
            }
        }.build()
) {
    /** The records of [realm], in every federation. */
    suspend fun fetch(realm: String): RealmFetch = withContext(Dispatchers.IO) {
        val name = realm.lowercase()
        try {
            client.newCall(Request.Builder().url("$baseUrl/v1/named/${RealmAnswer.TYPE}/$name").get().build()).execute().use { response ->
                when {
                    // An older map server (before map version 3) has no named records.
                    response.code == 404 -> RealmFetch.Unreachable("the map server doesn't serve realm records (HTTP 404)")
                    !response.isSuccessful -> RealmFetch.Unreachable("HTTP ${response.code}")
                    else -> {
                        val body = response.body ?: return@use RealmFetch.Unreachable("empty response body")
                        val bytes = GeckoClient.readCapped(body, MAX_ANSWER_BYTES)
                            ?: return@use RealmFetch.Unreachable("answer larger than $MAX_ANSWER_BYTES bytes")
                        try {
                            RealmFetch.Fetched(bytes, RealmAnswer.verify(bytes, name, publicKey()))
                        } catch (e: GeoPkiVerificationException) {
                            RealmFetch.ProofFailure(e.message ?: "proof verification failed")
                        }
                    }
                }
            }
        } catch (e: Exception) {
            RealmFetch.Unreachable(e.message ?: e::class.java.simpleName)
        }
    }

    companion object {
        /** A realm's answer is a few KB (CA certificates included); more is an attacker's body, see [GeckoClient.MAX_ANSWER_BYTES]. */
        const val MAX_ANSWER_BYTES = 1_000_000L
    }
}
