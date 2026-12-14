package com.thesis.geckowifi.enterprise

import com.thesis.geckowifi.data.model.AAADomain
import com.thesis.geckowifi.data.model.AuthServer
import com.thesis.geckowifi.data.model.EAPMethodSpec
import com.thesis.geckowifi.data.model.EnterpriseIdentity
import com.thesis.geckowifi.data.model.GeoCertificate
import com.thesis.geckowifi.data.model.Subject
import com.thesis.geckowifi.data.model.WiFiIdentity
import com.thesis.geckowifi.verification.ObservedAuthServer
import com.thesis.geckowifi.geopki.crypto.CtLogServer
import com.thesis.geckowifi.geopki.crypto.MAP_HEAD_VERSION
import com.thesis.geckowifi.geopki.crypto.MapHead
import com.thesis.geckowifi.geopki.crypto.NamedProof
import com.thesis.geckowifi.geopki.crypto.SignedConsistencyHead
import com.thesis.geckowifi.geopki.crypto.SignedMapHead
import com.thesis.geckowifi.geopki.crypto.bytesToHash
import com.thesis.geckowifi.geopki.crypto.leafHash
import com.thesis.geckowifi.geopki.crypto.namedKey
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import okio.ByteString.Companion.toByteString
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Base64
import geopki.NamedProof as ProtoNamedProof
import geopki.NamedResponse as ProtoNamedResponse
import geopki.SignedConsistencyHead as ProtoSignedConsistencyHead
import geopki.trillian.Proof as ProtoTrillianProof

/**
 * Test material for the eduroam path: a map server key, realm records in
 * signed map answers (map version 3), the lab chains in `eap-chains/`.
 */
object EnterpriseFixtures {
    val now: Instant = Instant.parse("2026-10-20T12:00:00Z")

    /** The map server's key: what realm answers are verified against. */
    val serverKey: KeyPair = ecKey()
    val otherKey: KeyPair = ecKey()

    val ca: X509Certificate = pem("genuine-ca")
    val leaf: X509Certificate = pem("genuine-leaf")

    fun pem(name: String): X509Certificate =
        EnterpriseFixtures::class.java.getResourceAsStream("/eap-chains/$name.pem")!!.use {
            CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
        }

    /**
     * A realm record as the map stores it (geopki `crypto.NamedRecord` with a
     * `wifi.Realm` payload), in JSON. [name] is the record's name, [realm] the
     * payload's. The authority's signature is a placeholder: the app doesn't
     * check it, the map server did when it accepted the record.
     */
    fun record(
        federation: String = "eduroam",
        realm: String = "homeuni.test",
        name: String = realm,
        method: String = "peap",
        phase2: String = "mschapv2",
        outer: String = "anonymous@homeuni.test",
        cas: List<X509Certificate> = listOf(ca),
        names: List<String> = listOf("radius.homeuni.test"),
        validFrom: Instant? = now.minusSeconds(3600),
        expiresAt: Instant = now.plusSeconds(86_400),
        payloadVersion: Int = 1,
        extra: Map<String, String> = emptyMap()
    ): ByteArray = buildJsonObject {
        put("version", 1)
        put("type", "realm")
        put("name", name)
        put("authority", "fed-op")
        validFrom?.let { put("not_valid_before", it.toString()) }
        put("not_valid_after", expiresAt.toString())
        putJsonObject("payload") {
            put("version", payloadVersion)
            put("realm", realm)
            put("federation", federation)
            put("display_name", "Home University")
            putJsonArray("eap_methods") {
                add(buildJsonObject { put("method", method); putJsonArray("phase2") { add(JsonPrimitive(phase2)) } })
            }
            if (outer.isNotEmpty()) put("outer_identity", outer)
            putJsonArray("servers") {
                add(buildJsonObject {
                    put("names", buildJsonArray { names.forEach { add(JsonPrimitive(it)) } })
                    put("ca_spki_sha256", buildJsonArray { cas.forEach { add(JsonPrimitive(ObservedAuthServer.spkiSha256(it))) } })
                    put("ca_certificates", buildJsonArray { cas.forEach { add(JsonPrimitive(Base64.getEncoder().encodeToString(it.encoded))) } })
                })
            }
            extra.forEach { (k, v) -> put(k, v) }
        }
        put("signature", "MEUCIQ==")
    }.toString().toByteArray()

    /**
     * The map server's answer for realm [realm] holding [records]: a named
     * tree with that one key, a map head of [version] over it signed with
     * [key], and a one-entry consistency log holding the map head.
     */
    fun answer(
        records: List<ByteArray>,
        realm: String = "homeuni.test",
        key: KeyPair = serverKey,
        version: Int = MAP_HEAD_VERSION
    ): ByteArray {
        val bitmap = ByteArray(32)
        val namedRoot = NamedProof(bitmap, emptyList()).rootFor(namedKey("realm", realm), records.map { sha256(it) })
        val timestamp = now.toEpochMilli() * 1_000_000L
        val head = MapHead(version, bytesToHash(ByteArray(32)), timestamp, emptyList<CtLogServer>(),
            if (version >= 3) bytesToHash(namedRoot) else null)
        val smh = SignedMapHead(head, ecdsa(key, head.tbsBytes()))
        val log = SignedConsistencyHead(bytesToHash(leafHash(smh.toProtoBytes())), timestamp, 1, ByteArray(0))
        val sch = log.copy(signature = ecdsa(key, log.tbsBytes()))
        return ProtoNamedResponse.ADAPTER.encode(ProtoNamedResponse(
            geopki_SignedConsistencyHead = ProtoSignedConsistencyHead(
                RootHash = sch.rootHash.bytes.toByteString(), Timestamp = sch.timestamp, Size = sch.size,
                Signature = sch.signature.toByteString()),
            geopki_SignedMapHead = smh.toProto(),
            InclusionProof = ProtoTrillianProof.ADAPTER.encode(ProtoTrillianProof(leaf_index = 0, hashes = emptyList())).toByteString(),
            Records = records.map { it.toByteString() },
            Proof = ProtoNamedProof(Bitmap = bitmap.toByteString(), Siblings = emptyList())
        ))
    }

    /** The answer for [record]'s realm holding just [record]. */
    fun sign(record: ByteArray, key: KeyPair = serverKey): ByteArray = answer(listOf(record), key = key)

    fun verified(bytes: ByteArray, realm: String = "homeuni.test"): RealmAnswer = RealmAnswer.verify(bytes, realm, serverKey.public)

    /** The pins of [record], in its own realm and federation. */
    fun pins(record: ByteArray = record()): AuthenticatedEapPins {
        val json = kotlinx.serialization.json.Json.parseToJsonElement(String(record)) as JsonObject
        val realm = (json["name"] as JsonPrimitive).content
        val federation = ((json["payload"] as JsonObject)["federation"] as JsonPrimitive).content
        return (AuthenticatedEapPins.fromRealmAnswer(verified(answer(listOf(record), realm), realm), federation, realm, now) as PinResult.Ok).pins
    }

    private fun ecdsa(key: KeyPair, data: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(key.private)
        update(data)
        sign()
    }

    private fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

    /**
     * A site registration for `eduroam-lab`: [federation] (null = closed
     * network) and the operator's own [realms], whose server comes with the
     * lab CA certificate unless [withCaCertificate] is false.
     */
    fun siteCert(federation: String?, realms: List<String>, withCaCertificate: Boolean = true, id: String = "site-cert") = GeoCertificate(
        schemaVersion = 3, certificateId = id,
        subject = Subject("sp.test", "Lab Operator"),
        wifi = WiFiIdentity(
            ssid = "eduroam-lab", authModeNames = listOf("wpa2-enterprise"),
            enterprise = EnterpriseIdentity(federation, if (realms.isEmpty()) emptyList() else listOf(AAADomain(
                realms = realms,
                eapMethods = listOf(EAPMethodSpec("peap", listOf("mschapv2"))),
                servers = listOf(AuthServer(
                    names = listOf("radius.site.test"),
                    caSPKIHashes = listOf(ObservedAuthServer.spkiSha256(ca)),
                    caCertificates = if (withCaCertificate) listOf(Base64.getEncoder().encodeToString(ca.encoded)) else emptyList()
                ))
            )))
        ),
        notValidAfter = "2099-01-01T00:00:00Z"
    )

    fun site(federation: String?, realms: List<String> = emptyList(), withCaCertificate: Boolean = true): EnterpriseSite =
        EnterpriseSite.from("eduroam-lab", listOf(siteCert(federation, realms, withCaCertificate)))!!

    private fun ecKey(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
}
