package com.thesis.geckowifi.sim.certs

import com.thesis.geckowifi.sim.pki.TestPki
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.security.cert.X509Certificate
import java.time.Instant

/**
 * Realm records as the map's named tree stores them (geopki
 * `crypto.NamedRecord` with a `wifi.Realm` payload), in JSON: the bytes the
 * named tree hashes and the app parses. Every field is a parameter, so tests
 * can also build records the app must reject.
 */
object RealmRecordBuilder {
    /**
     * A record for [name] (the record's name; [realm] is the payload's, normally
     * the same) in [federation]: users of the realm authenticate with
     * [method]/[phase2] against [names], in a chain to one of [cas].
     * The authority's signature is a placeholder: the app doesn't check it,
     * the map server did when it accepted the record.
     */
    fun record(
        federation: String,
        realm: String,
        cas: List<X509Certificate>,
        names: List<String>,
        expiresAt: Instant,
        validFrom: Instant? = null,
        name: String = realm,
        method: String = "peap",
        phase2: String = "mschapv2",
        outer: String = "anonymous@$realm",
        displayName: String = "Home University",
        authority: String = "fed-op",
        recordVersion: Int = 1,
        type: String = "realm",
        payloadVersion: Int = 1,
        extra: Map<String, String> = emptyMap()
    ): ByteArray = buildJsonObject {
        put("version", recordVersion)
        put("type", type)
        put("name", name)
        put("authority", authority)
        validFrom?.let { put("not_valid_before", it.toString()) }
        put("not_valid_after", expiresAt.toString())
        putJsonObject("payload") {
            put("version", payloadVersion)
            put("realm", realm)
            put("federation", federation)
            put("display_name", displayName)
            putJsonArray("eap_methods") {
                add(buildJsonObject { put("method", method); putJsonArray("phase2") { add(JsonPrimitive(phase2)) } })
            }
            if (outer.isNotEmpty()) put("outer_identity", outer)
            putJsonArray("servers") {
                add(buildJsonObject {
                    put("names", buildJsonArray { names.forEach { add(JsonPrimitive(it)) } })
                    put("ca_spki_sha256", buildJsonArray { cas.forEach { add(JsonPrimitive(TestPki.spkiSha256(it))) } })
                    put("ca_certificates", buildJsonArray { cas.forEach { add(JsonPrimitive(TestPki.base64Der(it))) } })
                })
            }
            extra.forEach { (k, v) -> put(k, v) }
        }
        put("signature", "MEUCIQ==")
    }.toString().toByteArray()
}
