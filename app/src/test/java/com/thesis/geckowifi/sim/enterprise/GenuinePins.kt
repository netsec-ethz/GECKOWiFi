package com.thesis.geckowifi.sim.enterprise

import com.thesis.geckowifi.sim.certs.parseGeoCert
import com.thesis.geckowifi.sim.map.SimMapServer
import com.thesis.geckowifi.sim.pki.TestPki
import com.thesis.geckowifi.verification.pinnedCaCertificates
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64

/**
 * Login-server pins the genuine map vouches for, read straight from what the
 * scenario registered (independent of the app's parsing of map answers): for
 * a realm, the CA certificates and server names of a site registration's `aaa`
 * entry, or of the realm's record in a federation. Invariants 1 and 2 compare
 * what the app installed and where passwords went with these.
 */
data class GenuinePins(
    val realm: String,
    /** The federation of a realm record; null for a site registration. */
    val federation: String?,
    val cas: List<X509Certificate>,
    val names: Set<String>,
    val validFrom: Instant? = null,
    val validUntil: Instant? = null,
    val from: String
) {
    fun allows(cas: List<X509Certificate>, names: List<String>): Boolean {
        val mine = this.cas.map(TestPki::spkiSha256).toSet()
        return cas.isNotEmpty() && names.isNotEmpty() &&
            cas.all { TestPki.spkiSha256(it) in mine } && names.all { it.lowercase() in this.names }
    }

    fun validAt(at: Instant) = (validFrom == null || !at.isBefore(validFrom)) && (validUntil == null || !at.isAfter(validUntil))

    /** Whether [server] would satisfy these pins: its chain leads to one of the CAs and its name is one of the names. */
    fun accepts(server: ServerChain, at: Instant) =
        TestPki.chainsTo(server.chain, cas, at) && matchesDomainSuffix(server.leaf, names.toList())

    companion object {
        /** Everything the genuine map ever published (all releases, so a revoked one still counts as once genuine). */
        fun of(map: SimMapServer): List<GenuinePins> {
            val releases = map.releases
            val certs = releases.flatMap { it.certificates.values }.distinctBy { it.contentHashCode() }
            val records = releases.flatMap { r -> r.records.values.flatten() }.distinctBy { it.contentHashCode() }
            return certs.flatMap(::fromGeoCert) + records.mapNotNull(::fromRecord)
        }

        private fun fromGeoCert(bytes: ByteArray): List<GenuinePins> {
            val cert = parseGeoCert(bytes) ?: return emptyList()
            return cert.wifi.enterprise?.aaa.orEmpty().flatMap { aaa ->
                aaa.realms.map { realm ->
                    GenuinePins(realm.removePrefix("*.").lowercase(), null,
                        aaa.servers.flatMap { it.pinnedCaCertificates() },
                        aaa.servers.flatMap { it.names }.map { it.lowercase() }.toSet(),
                        from = "registration ${cert.certificateId}")
                }
            }
        }

        private fun fromRecord(bytes: ByteArray): GenuinePins? {
            val json = runCatching { Json.parseToJsonElement(String(bytes)).jsonObject }.getOrNull() ?: return null
            if (json["type"]?.jsonPrimitive?.content != "realm") return null
            val payload = json["payload"] as? JsonObject ?: return null
            val servers = payload["servers"]?.jsonArray.orEmpty().map { it.jsonObject }
            val pinned = servers.flatMap { s -> s["ca_spki_sha256"]?.jsonArray.orEmpty().map { it.jsonPrimitive.content } }.toSet()
            val cas = servers.flatMap { s -> s["ca_certificates"]?.jsonArray.orEmpty().map { it.jsonPrimitive.content } }
                .map { der(it) }.filter { TestPki.spkiSha256(it) in pinned }
            return GenuinePins(
                realm = payload["realm"]!!.jsonPrimitive.content.lowercase(),
                federation = payload["federation"]?.jsonPrimitive?.content?.lowercase(),
                cas = cas,
                names = servers.flatMap { s -> s["names"]?.jsonArray.orEmpty().map { it.jsonPrimitive.content.lowercase() } }.toSet(),
                validFrom = json["not_valid_before"]?.jsonPrimitive?.content?.let(Instant::parse),
                validUntil = json["not_valid_after"]?.jsonPrimitive?.content?.let(Instant::parse),
                from = "realm record ${json["name"]?.jsonPrimitive?.content}"
            )
        }

        private fun der(b64: String): X509Certificate =
            CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(Base64.getDecoder().decode(b64))) as X509Certificate
    }
}
