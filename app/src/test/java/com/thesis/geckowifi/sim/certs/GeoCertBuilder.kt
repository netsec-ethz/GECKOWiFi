package com.thesis.geckowifi.sim.certs

import com.thesis.geckowifi.data.model.GeoCertificate
import com.thesis.geckowifi.data.model.GeoCertificateFormat
import com.thesis.geckowifi.sim.pki.TestPki
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.security.cert.X509Certificate
import java.time.Instant
import kotlin.math.cos

/**
 * Builds GeoCerts exactly as the map server stores and serves them (geopki's
 * certificate JSON with the WiFi network in `extensions.wifi`, see
 * `docs/geocert-wifi.md` and `lab/certs/`). The result is raw bytes: the map
 * tree hashes them and the client derives the certificate's types from them,
 * so what a test registers is byte for byte what the app receives.
 *
 * ```
 * val cert = geoCert("airport-free") {
 *     domain = "airport-wipkingen.com"
 *     square(lat = 47.3769, lng = 8.5417, sideMeters = 400)
 *     wifi {
 *         ssid = "Wipkingen Airport Free"; authModes("open")
 *         portal { primary("login.airport-wipkingen.com", genuineKey) }
 *     }
 * }
 * ```
 *
 * Defaults give a valid, evaluable certificate; every field can be changed,
 * also to values the app must reject (unknown auth modes, foreign critical
 * extensions, wrong versions), and [raw] adds fields the format doesn't know.
 */
@DslMarker
annotation class GeoCertDsl

fun geoCert(id: String, block: GeoCertBuilder.() -> Unit): ByteArray = GeoCertBuilder(id).apply(block).bytes()

@GeoCertDsl
class GeoCertBuilder(private val id: String) {
    /** Core certificate format version (`crypto.CertificateVersion`); the app reads 1. */
    var version: Int = 1
    var domain: String = "operator.test"
    var notValidBefore: Instant? = null
    var notValidAfter: Instant = Instant.parse("2035-01-01T00:00:00Z")

    /** Extension names that must be understood; "wifi" is added when [wifi] is used, unless [wifiCritical] is false. */
    val critical = mutableListOf<String>()
    var wifiCritical: Boolean = true

    private val areas = mutableListOf<JsonObject>()
    private val altitudes = mutableListOf<Pair<Double, Double>>()
    private var wifi: WifiBuilder? = null
    private val otherExtensions = linkedMapOf<String, JsonElement>()
    private val rawFields = linkedMapOf<String, JsonElement>()

    /**
     * One polygon area (geopki's `[exteriors, interiors]` layout, rings of
     * `[lng, lat]`, closed), with its altitude range in metres.
     */
    fun area(ring: List<Pair<Double, Double>>, minAltitude: Double = -500.0, maxAltitude: Double = 9000.0) {
        val closed = if (ring.first() == ring.last()) ring else ring + ring.first()
        areas += buildJsonObject {
            put("type", "MultiPolygon")
            put("coordinates", buildJsonArray {
                add(buildJsonArray { add(buildJsonArray { closed.forEach { (lng, lat) -> add(point(lng, lat)) } }) })
                add(JsonArray(emptyList()))
            })
        }
        altitudes += minAltitude to maxAltitude
    }

    /** A square of [sideMeters] centred on ([lat], [lng]); like `square()` in `lab/golden/golden_fixtures.py`. */
    fun square(lat: Double, lng: Double, sideMeters: Double, minAltitude: Double = -500.0, maxAltitude: Double = 9000.0) {
        val h = sideMeters / 2
        val dLat = h / 111_320
        val dLng = h / (111_320 * cos(Math.toRadians(lat)))
        area(listOf(lng - dLng to lat - dLat, lng + dLng to lat - dLat, lng + dLng to lat + dLat, lng - dLng to lat + dLat),
            minAltitude, maxAltitude)
    }

    fun wifi(block: WifiBuilder.() -> Unit) {
        wifi = (wifi ?: WifiBuilder()).apply(block)
    }

    /** A non-WiFi extension (a shop, a lease, ...): makes the certificate one of that type too. */
    fun extension(name: String, value: JsonElement = buildJsonObject { put("version", 1) }) {
        otherExtensions[name] = value
    }

    /** A top-level field as is, e.g. one the format doesn't define. */
    fun raw(name: String, value: JsonElement) {
        rawFields[name] = value
    }

    fun json(): JsonObject = buildJsonObject {
        put("version", version)
        put("certificate_id", id)
        put("domain", domain)
        put("areas", JsonArray(areas))
        put("areas_altitude", buildJsonArray { altitudes.forEach { (lo, hi) -> add(buildJsonArray { add(JsonPrimitive(lo)); add(JsonPrimitive(hi)) }) } })
        notValidBefore?.let { put("not_valid_before", it.toString()) }
        put("not_valid_after", notValidAfter.toString())
        val crit = (if (wifi != null && wifiCritical) listOf(GeoCertificateFormat.WIFI) else emptyList()) + critical
        if (crit.isNotEmpty()) put("critical", buildJsonArray { crit.distinct().forEach { add(JsonPrimitive(it)) } })
        val extensions = buildMap {
            wifi?.let { put(GeoCertificateFormat.WIFI, it.json()) }
            putAll(otherExtensions)
        }
        if (extensions.isNotEmpty()) put("extensions", JsonObject(extensions))
        rawFields.forEach { (k, v) -> put(k, v) }
    }

    fun bytes(): ByteArray = json().toString().toByteArray(Charsets.UTF_8)

    private fun point(lng: Double, lat: Double) = buildJsonArray { add(JsonPrimitive(lng)); add(JsonPrimitive(lat)) }
}

@GeoCertDsl
class WifiBuilder {
    /** The wifi extension's own version; the app reads 1. */
    var version: Int = 1
    var operator: String? = "Test Operator"
    var ssid: String? = null
    var ssidShared: Boolean = false
    /** "required", "optional", or null (not stated). */
    var pmf: String? = null
    private val authModes = mutableListOf<String>()
    private var portal: PortalBuilder? = null
    private var enterprise: EnterpriseBuilder? = null
    private val rawFields = linkedMapOf<String, JsonElement>()

    /** Wire names: "open", "owe", "wpa2-personal", "wpa3-personal", "wpa2-enterprise", "wpa3-enterprise", ... */
    fun authModes(vararg modes: String) {
        authModes += modes
    }

    fun portal(block: PortalBuilder.() -> Unit) {
        portal = (portal ?: PortalBuilder()).apply(block)
    }

    fun enterprise(federation: String?, block: EnterpriseBuilder.() -> Unit = {}) {
        enterprise = EnterpriseBuilder(federation).apply(block)
    }

    fun raw(name: String, value: JsonElement) {
        rawFields[name] = value
    }

    fun json(): JsonObject = buildJsonObject {
        put("version", version)
        operator?.let { put("operator", it) }
        ssid?.let { put("ssid", it) }
        if (ssidShared) put("ssid_shared", true)
        if (authModes.isNotEmpty()) put("auth_modes", buildJsonArray { authModes.forEach { add(JsonPrimitive(it)) } })
        pmf?.let { put("pmf", it) }
        enterprise?.let { put("enterprise", it.json()) }
        portal?.let { put("portal", it.json()) }
        rawFields.forEach { (k, v) -> put(k, v) }
    }
}

@GeoCertDsl
class PortalBuilder {
    private val domains = mutableListOf<JsonObject>()

    /** The entry point of the portal: the only role that can start a session. */
    fun primary(name: String, vararg pinned: X509Certificate) = domain(name, "primary", pinned.map(TestPki::spkiSha256))

    /** Valid only after a primary domain of the same certificate (e.g. a payment page). */
    fun delegate(name: String, vararg pinned: X509Certificate) = domain(name, "delegate", pinned.map(TestPki::spkiSha256))

    /** Any role and pins as strings, also ones the app must not accept (unknown role, no pins). */
    fun domain(name: String, role: String?, pinnedSpkiSha256: List<String>) {
        domains += buildJsonObject {
            put("name", name)
            role?.let { put("role", it) }
            put("pinned_spki_sha256", buildJsonArray { pinnedSpkiSha256.forEach { add(JsonPrimitive(it)) } })
        }
    }

    fun json(): JsonObject = buildJsonObject { put("domains", JsonArray(domains)) }
}

@GeoCertDsl
class EnterpriseBuilder(private val federation: String?) {
    private val aaa = mutableListOf<JsonObject>()

    /**
     * The servers of the operator's own users with [realms] ("ethz.ch",
     * "*.ethz.ch"): [serverNames] in a chain to [ca], which is pinned by key
     * and, unless [withCaCertificate] is false, included as a certificate.
     */
    fun aaa(
        vararg realms: String,
        ca: X509Certificate,
        serverNames: List<String>,
        method: String = "peap",
        phase2: List<String> = listOf("mschapv2"),
        withCaCertificate: Boolean = true,
        pinnedLeaves: List<X509Certificate> = emptyList()
    ) {
        aaa += buildJsonObject {
            put("realms", buildJsonArray { realms.forEach { add(JsonPrimitive(it)) } })
            put("eap_methods", buildJsonArray {
                add(buildJsonObject {
                    put("method", method)
                    put("phase2", buildJsonArray { phase2.forEach { add(JsonPrimitive(it)) } })
                })
            })
            put("servers", buildJsonArray {
                add(buildJsonObject {
                    put("names", buildJsonArray { serverNames.forEach { add(JsonPrimitive(it)) } })
                    if (pinnedLeaves.isNotEmpty()) {
                        put("pinned_spki_sha256", buildJsonArray { pinnedLeaves.forEach { add(JsonPrimitive(TestPki.spkiSha256(it))) } })
                    }
                    put("ca_spki_sha256", buildJsonArray { add(JsonPrimitive(TestPki.spkiSha256(ca))) })
                    if (withCaCertificate) put("ca_certificates", buildJsonArray { add(JsonPrimitive(TestPki.base64Der(ca))) })
                })
            })
        }
    }

    fun json(): JsonObject = buildJsonObject {
        federation?.let { put("federation", it) }
        put("aaa", JsonArray(aaa))
    }
}

/** Reads [bytes] the way the app does ([GeoCertificateFormat] with the client's JSON settings). */
fun parseGeoCert(bytes: ByteArray): GeoCertificate? =
    GeoCertificateFormat.decode(CLIENT_JSON, String(bytes, Charsets.UTF_8))

/** The same settings as `GeckoClient`'s certificate parser. */
private val CLIENT_JSON = Json {
    ignoreUnknownKeys = true
    coerceInputValues = true
}
