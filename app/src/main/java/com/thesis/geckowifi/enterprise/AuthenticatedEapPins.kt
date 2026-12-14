package com.thesis.geckowifi.enterprise

import com.thesis.geckowifi.data.model.AuthServer
import com.thesis.geckowifi.data.model.EAPMethodSpec
import com.thesis.geckowifi.data.model.GeoCertificate
import com.thesis.geckowifi.verification.pinnedCaCertificates
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant

/** Outer EAP method. EAP-TLS is not offered: it needs a client certificate, which this demo doesn't provision. */
enum class EapMethod { PEAP, TTLS }

/** Inner (phase 2) method, as Android's `WifiEnterpriseConfig.Phase2` names them. */
enum class Phase2 { PAP, MSCHAP, MSCHAPV2, GTC }

/** Where a set of pins came from, for the UI and the evidence log. */
sealed interface PinSource {
    /** The realm's record in the map's named tree, from a verified map answer ([RealmAnswer]). */
    data class RealmRecord(
        /** The record's not_valid_before, if it has one. */
        val validFrom: Instant?,
        val expiresAt: Instant,
        val supportUrl: String?,
        /** The home institution's name, from the record ("Uni Wipkingen"). */
        val displayName: String?,
        /** The registration authority that signed it, e.g. the federation operator ("switch"). */
        val authority: String,
        /** When the map server signed the map head the answer was proven against (epoch millis). */
        val mapHeadMillis: Long
    ) : PinSource

    /** The `aaa` entry of a site GeoCert that arrived with a verified map proof (local user). */
    data class SiteCertificate(val certificateId: String) : PinSource
}

sealed interface PinResult {
    data class Ok(val pins: AuthenticatedEapPins) : PinResult

    /** The source was readable but must not be used; [reason] says why, in plain words. */
    data class Rejected(val reason: String) : PinResult
}

/**
 * The EAP settings of one realm, from an authenticated source: the only thing
 * credentials may ever be attached to (see [EnterpriseAccount.EnterpriseProfileBuilder]).
 * The constructor is private; instances come only from the two factories
 * below, which check where the values came from:
 *
 * - [fromRealmAnswer]: the realm's record in the map (visitor case).
 * - [fromSiteCertificate]: the site GeoCert's `aaa` entry for the realm (local
 *   user). Its input must be a certificate from a verified map answer
 *   ([com.thesis.geckowifi.data.remote.GeckoResponse.Success]); a
 *   [GeoCertificate] built by hand isn't evidence of anything.
 *
 * Android's supplicant then enforces [caCertificates] and [serverNames] inside
 * the handshake, so the inner exchange (and the password) only ever reaches a
 * server that proves this identity.
 */
class AuthenticatedEapPins private constructor(
    val realm: String,
    /**
     * The federation these pins are valid in: the record's (always set) for a
     * realm record, the site's (null for a closed network) for site pins. A
     * realm's servers are only defined within a federation.
     */
    val federation: String?,
    val method: EapMethod,
    val phase2: Phase2,
    /** Sent in the clear before the tunnel is up; never the user's real identity. */
    val outerIdentity: String,
    val caCertificates: List<X509Certificate>,
    /** Exact server names, each used as a `domain_suffix_match` entry. */
    val serverNames: List<String>,
    val source: PinSource
) {
    override fun toString() = "AuthenticatedEapPins(${federation?.let { "$it/" }.orEmpty()}$realm, $method/$phase2, servers=$serverNames, source=$source)"

    companion object {
        /** Tolerated device-clock skew for a record's `not_valid_before`. */
        private val CLOCK_SKEW: Duration = Duration.ofMinutes(5)

        /**
         * Pins for a visitor of [expectedFederation] from realm [expectedRealm]'s
         * record in [answer], a verified map answer ([RealmAnswer.verify]). The
         * record must be the only one of that federation, valid at [now], and its
         * payload a realm record (geopki `wifi.Realm`) for exactly this realm and
         * federation. A realm without a record in the federation isn't handled
         * here: check [RealmAnswer.recordsOf] first, it is an answer, not an error.
         */
        fun fromRealmAnswer(
            answer: RealmAnswer,
            expectedFederation: String,
            expectedRealm: String,
            now: Instant = Instant.now()
        ): PinResult {
            if (!answer.realm.equals(expectedRealm, ignoreCase = true)) {
                return PinResult.Rejected("the answer is for realm ${answer.realm}, not $expectedRealm")
            }
            val records = answer.recordsOf(expectedFederation)
            val record = records.singleOrNull() ?: return PinResult.Rejected(
                "the map has ${if (records.isEmpty()) "no" else records.size.toString()} records for $expectedRealm in $expectedFederation")
            if (record.notValidBefore?.isAfter(now.plus(CLOCK_SKEW)) == true) {
                return PinResult.Rejected("the realm record is only valid from ${record.notValidBefore}; check the device clock")
            }
            if (now.isAfter(record.notValidAfter)) {
                return PinResult.Rejected("the realm record expired at ${record.notValidAfter}")
            }
            val realm = runCatching { realmJson.decodeFromJsonElement(RealmPayload.serializer(), record.payload) }.getOrNull()
                ?: return PinResult.Rejected("the realm record's payload can't be read")
            if (realm.version != 1) return PinResult.Rejected("unsupported realm record version ${realm.version}")
            if (realm.realm != record.name) {
                return PinResult.Rejected("the record names realm ${record.name}, its payload ${realm.realm}")
            }
            if (!realm.federation.equals(expectedFederation, ignoreCase = true)) {
                return PinResult.Rejected("the record is for federation ${realm.federation}, this network is in $expectedFederation")
            }

            val (method, phase2) = chooseMethod(realm.eapMethods)
                ?: return PinResult.Rejected("the realm record lists no EAP method this app supports")
            val outer = outerIdentity(realm.outerIdentity.orEmpty(), realm.realm) ?: return PinResult.Rejected(
                "the outer identity ${realm.outerIdentity} isn't in realm ${realm.realm}")
            val pinnable = pinnable(realm.servers)
            if (pinnable.isEmpty()) {
                return PinResult.Rejected("the realm record has no server with a pinned CA certificate")
            }
            return build(realm.realm, realm.federation.lowercase(), method, phase2, outer,
                pinnable.flatMap { it.second }.distinctBy { it.encoded.contentHashCode() },
                pinnable.flatMap { it.first }.distinct(),
                PinSource.RealmRecord(record.notValidBefore, record.notValidAfter, realm.supportUrl?.ifBlank { null },
                    realm.displayName?.ifBlank { null }, record.authority, answer.mapHeadMillis))
        }

        /**
         * Pins for [userRealm] from [certificate]'s `aaa` entry covering it
         * (a local user). Only servers that come with CA certificates can be
         * pinned: Android pins a CA certificate, not a key hash, so an entry
         * with only `ca_spki_sha256` or leaf pins gives nothing to enforce.
         * Several servers in the entry are pinned together (any registered CA,
         * any registered name); they are one operator's servers for one realm.
         */
        fun fromSiteCertificate(certificate: GeoCertificate, userRealm: String): PinResult {
            val aaa = certificate.wifi.enterprise?.aaa.orEmpty().firstOrNull { it.coversRealm(userRealm) }
                ?: return PinResult.Rejected("${certificate.certificateId} registers no servers for realm $userRealm")
            val (method, phase2) = chooseMethod(aaa.eapMethods)
                ?: return PinResult.Rejected("${certificate.certificateId} lists no EAP method this app supports for $userRealm")
            val pinnable = pinnable(aaa.servers)
            if (pinnable.isEmpty()) {
                return PinResult.Rejected("${certificate.certificateId} registers no CA certificate for $userRealm, so Android has nothing to pin")
            }
            val realm = userRealm.lowercase()
            val federation = certificate.wifi.enterprise?.federation?.takeIf { it.isNotBlank() }?.lowercase()
            return build(realm, federation, method, phase2, "anonymous@$realm",
                pinnable.flatMap { it.second }.distinctBy { it.encoded.contentHashCode() },
                pinnable.flatMap { it.first }.distinct(),
                PinSource.SiteCertificate(certificate.certificateId))
        }

        /** The first EAP method (and its first inner method) this app supports. */
        private fun chooseMethod(specs: List<EAPMethodSpec>): Pair<EapMethod, Phase2>? = specs.firstNotNullOfOrNull { spec ->
            val m = parseMethod(spec.method) ?: return@firstNotNullOfOrNull null
            spec.phase2.firstNotNullOfOrNull { parsePhase2(m, it) }?.let { m to it }
        }

        /**
         * The servers Android can pin: with names and CA certificates whose key
         * is pinned. Android pins a CA certificate, not a key hash, so a server
         * with only `ca_spki_sha256` or leaf pins gives nothing to enforce.
         */
        private fun pinnable(servers: List<AuthServer>): List<Pair<List<String>, List<X509Certificate>>> =
            servers.filter { it.names.isNotEmpty() }
                .map { it.names to it.pinnedCaCertificates() }
                .filter { (_, cas) -> cas.isNotEmpty() }

        private val realmJson = Json { ignoreUnknownKeys = false }

        private fun build(
            realm: String, federation: String?, method: EapMethod, phase2: Phase2, outer: String,
            cas: List<X509Certificate>, names: List<String>, source: PinSource
        ): PinResult {
            if (cas.isEmpty()) return PinResult.Rejected("no CA certificate to pin")
            // A leaf certificate pinned as "CA" would also be accepted by the supplicant;
            // insisting on real CA certificates keeps the pin's meaning what it says.
            if (cas.any { it.basicConstraints < 0 }) return PinResult.Rejected("a pinned certificate is not a CA certificate")
            if (names.isEmpty()) return PinResult.Rejected("no server name to pin; a CA pin alone accepts every server that CA signed")
            if (names.any { !SERVER_NAME.matches(it) }) return PinResult.Rejected("invalid server name in ${names.joinToString()}")
            return PinResult.Ok(AuthenticatedEapPins(realm, federation, method, phase2, outer, cas, names.map { it.lowercase() }, source))
        }

        /** DNS name; notably no ';', which separates entries in `domain_suffix_match`. */
        private val SERVER_NAME = Regex("""^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$""")

        private fun parseMethod(value: String): EapMethod? = when (value.trim().uppercase()) {
            "PEAP" -> EapMethod.PEAP
            "TTLS", "EAP-TTLS" -> EapMethod.TTLS
            else -> null
        }

        private fun parsePhase2(method: EapMethod, value: String): Phase2? = when (value.trim().uppercase()) {
            "MSCHAPV2" -> Phase2.MSCHAPV2
            "GTC" -> Phase2.GTC
            "PAP" -> Phase2.PAP.takeIf { method == EapMethod.TTLS } // PAP inside PEAP isn't a thing
            "MSCHAP" -> Phase2.MSCHAP.takeIf { method == EapMethod.TTLS }
            else -> null
        }

        /**
         * The outer identity is what the federation routes on, so it must be in
         * the record's own realm. Blank means "not given"; then an anonymous
         * one is used rather than leaking the real identity in the clear.
         */
        private fun outerIdentity(value: String, realm: String): String? {
            if (value.isBlank()) return "anonymous@${realm.lowercase()}"
            return value.takeIf { it.substringAfterLast('@', "").equals(realm, ignoreCase = true) }
        }
    }
}

/** The payload of a realm record (geopki `wifi.Realm`, version 1). */
@Serializable
private data class RealmPayload(
    val version: Int = 0,
    val realm: String = "",
    val federation: String = "",
    @SerialName("display_name") val displayName: String? = null,
    @SerialName("support_url") val supportUrl: String? = null,
    @SerialName("eap_methods") val eapMethods: List<EAPMethodSpec> = emptyList(),
    @SerialName("outer_identity") val outerIdentity: String? = null,
    val servers: List<AuthServer> = emptyList()
)
