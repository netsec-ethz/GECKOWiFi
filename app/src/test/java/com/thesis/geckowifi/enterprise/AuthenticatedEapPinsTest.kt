package com.thesis.geckowifi.enterprise

import com.thesis.geckowifi.data.model.AAADomain
import com.thesis.geckowifi.data.model.AuthServer
import com.thesis.geckowifi.data.model.EAPMethodSpec
import com.thesis.geckowifi.data.model.EnterpriseIdentity
import com.thesis.geckowifi.data.model.GeoCertificate
import com.thesis.geckowifi.data.model.WiFiIdentity
import com.thesis.geckowifi.enterprise.EnterpriseFixtures.answer
import com.thesis.geckowifi.enterprise.EnterpriseFixtures.ca
import com.thesis.geckowifi.enterprise.EnterpriseFixtures.leaf
import com.thesis.geckowifi.enterprise.EnterpriseFixtures.now
import com.thesis.geckowifi.enterprise.EnterpriseFixtures.otherKey
import com.thesis.geckowifi.enterprise.EnterpriseFixtures.record
import com.thesis.geckowifi.enterprise.EnterpriseFixtures.serverKey
import com.thesis.geckowifi.enterprise.EnterpriseFixtures.sign
import com.thesis.geckowifi.geopki.crypto.GeoPkiVerificationException
import com.thesis.geckowifi.verification.ObservedAuthServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.util.Base64

/** Which realm records and site registrations yield pins, and which don't. */
class AuthenticatedEapPinsTest {

    /** The whole visitor path: verify the map answer, then take the federation's record. */
    private fun verify(bytes: ByteArray, realm: String = "homeuni.test", at: Instant = now, federation: String = "eduroam"): PinResult =
        try {
            AuthenticatedEapPins.fromRealmAnswer(RealmAnswer.verify(bytes, realm, serverKey.public), federation, realm, at)
        } catch (e: GeoPkiVerificationException) {
            PinResult.Rejected("answer: ${e.message}")
        }

    private fun rejected(result: PinResult, containing: String) {
        assertTrue("expected rejection, got $result", result is PinResult.Rejected)
        val reason = (result as PinResult.Rejected).reason
        assertTrue("\"$reason\" should mention \"$containing\"", reason.contains(containing))
    }

    // --- realm records ---

    @Test
    fun validRecord_givesItsPins() {
        val pins = (verify(sign(record())) as PinResult.Ok).pins
        assertEquals("homeuni.test", pins.realm)
        assertEquals(EapMethod.PEAP, pins.method)
        assertEquals(Phase2.MSCHAPV2, pins.phase2)
        assertEquals("anonymous@homeuni.test", pins.outerIdentity)
        assertEquals(listOf(ca), pins.caCertificates)
        assertEquals(listOf("radius.homeuni.test"), pins.serverNames)
        val source = pins.source as PinSource.RealmRecord
        assertEquals("fed-op", source.authority)
        assertEquals(now.toEpochMilli(), source.mapHeadMillis)
    }

    // --- federation scoping ---

    @Test
    fun pinsCarryTheRecordsFederation() {
        val pins = (verify(sign(record())) as PinResult.Ok).pins
        assertEquals("eduroam", pins.federation)
        assertEquals("Home University", (pins.source as PinSource.RealmRecord).displayName)
    }

    @Test
    fun onlyTheRecordOfTheSitesFederationIsUsed() {
        val both = answer(listOf(record(federation = "govroam", names = listOf("radius-gov.homeuni.test")), record()))
        assertEquals(listOf("radius.homeuni.test"), (verify(both) as PinResult.Ok).pins.serverNames)
        assertEquals(listOf("radius-gov.homeuni.test"), (verify(both, federation = "govroam") as PinResult.Ok).pins.serverNames)
    }

    @Test
    fun recordOfAnotherFederationOnly_givesNoPins() =
        rejected(verify(sign(record(federation = "govroam"))), "no records for homeuni.test in eduroam")

    @Test
    fun twoRecordsInOneFederation_areRejected() =
        rejected(verify(answer(listOf(record(), record(names = listOf("radius2.homeuni.test"))))), "2 records")

    @Test
    fun federationIsComparedCaseInsensitively() {
        assertTrue(verify(sign(record(federation = "eduroam")), federation = "EduRoam") is PinResult.Ok)
    }

    // --- the map answer ---

    @Test
    fun answerSignedByAnotherKey_isRejected() = rejected(verify(sign(record(), otherKey)), "signature on the SMH is invalid")

    @Test
    fun answerOfMapVersion2_isRejected() = rejected(verify(answer(listOf(record()), version = 2)), "map version 2")

    @Test
    fun tamperedRecord_isRejected() {
        val bytes = sign(record())
        val genuine = geopki.NamedResponse.ADAPTER.decode(bytes)
        val swapped = genuine.copy(Records = listOf(okio.ByteString.of(*record(names = listOf("radius.attacker.test")))))
        rejected(verify(geopki.NamedResponse.ADAPTER.encode(swapped)), "don't match the signed named root")
    }

    @Test
    fun withheldRecord_isRejected() {
        val genuine = geopki.NamedResponse.ADAPTER.decode(sign(record()))
        rejected(verify(geopki.NamedResponse.ADAPTER.encode(genuine.copy(Records = emptyList()))), "proof of absence doesn't match")
    }

    @Test
    fun proofOfAbsence_verifies() {
        val answer = RealmAnswer.verify(answer(emptyList()), "homeuni.test", serverKey.public)
        assertTrue(answer.records.isEmpty())
        assertTrue(answer.recordsOf("eduroam").isEmpty())
    }

    @Test
    fun garbage_isRejectedNotThrown() = rejected(verify(byteArrayOf(1, 2, 3, 4)), "answer:")

    @Test
    fun answerForAnotherRealm_isRejected() =
        rejected(verify(sign(record(realm = "other.test", outer = "anonymous@other.test"))), "not (\"realm\", \"homeuni.test\")")

    @Test
    fun payloadForAnotherRealmThanTheRecord_isRejected() =
        rejected(verify(sign(record(realm = "other.test", name = "homeuni.test", outer = "anonymous@other.test"))), "its payload other.test")

    @Test
    fun realmIsComparedCaseInsensitively() {
        assertTrue(verify(sign(record()), realm = "HomeUni.Test") is PinResult.Ok)
    }

    @Test
    fun unknownPayloadField_isRejected() = rejected(verify(sign(record(extra = mapOf("rcoi" to "5A03BA0000")))), "can't be read")

    @Test
    fun unsupportedPayloadVersion_isRejected() = rejected(verify(sign(record(payloadVersion = 2))), "version 2")

    @Test
    fun expiredRecord_isRejected() = rejected(verify(sign(record(expiresAt = now.minusSeconds(1)))), "expired")

    @Test
    fun recordNotYetValid_isRejected() = rejected(verify(sign(record(validFrom = now.plusSeconds(3600)))), "only valid from")

    @Test
    fun smallClockSkew_isTolerated() {
        assertTrue(verify(sign(record(validFrom = now.plusSeconds(60)))) is PinResult.Ok)
    }

    @Test
    fun recordWithoutValidFrom_isAccepted() {
        assertTrue(verify(sign(record(validFrom = null))) is PinResult.Ok)
    }

    @Test
    fun eapTls_isRejected() = rejected(verify(sign(record(method = "tls"))), "no EAP method this app supports")

    @Test
    fun papInsidePeap_isRejected() = rejected(verify(sign(record(phase2 = "pap"))), "no EAP method this app supports")

    @Test
    fun ttlsPap_isAccepted() {
        val pins = (verify(sign(record(method = "ttls", phase2 = "pap"))) as PinResult.Ok).pins
        assertEquals(EapMethod.TTLS, pins.method)
        assertEquals(Phase2.PAP, pins.phase2)
    }

    @Test
    fun noCaCertificate_isRejected() = rejected(verify(sign(record(cas = emptyList()))), "no server with a pinned CA certificate")

    @Test
    fun leafPinnedAsCa_isRejected() = rejected(verify(sign(record(cas = listOf(leaf)))), "not a CA certificate")

    @Test
    fun noServerName_isRejected() = rejected(verify(sign(record(names = emptyList()))), "no server with a pinned CA certificate")

    @Test
    fun serverNameWithListSeparator_isRejected() =
        rejected(verify(sign(record(names = listOf("radius.homeuni.test;attacker.test")))), "invalid server name")

    @Test
    fun outerIdentityInAnotherRealm_isRejected() =
        rejected(verify(sign(record(outer = "anonymous@attacker.test"))), "isn't in realm")

    @Test
    fun missingOuterIdentity_becomesAnonymousNeverTheRealOne() {
        assertEquals("anonymous@homeuni.test", (verify(sign(record(outer = ""))) as PinResult.Ok).pins.outerIdentity)
    }

    // --- site registrations (local users) ---

    private val caHash = ObservedAuthServer.spkiSha256(ca)
    private val caB64 = Base64.getEncoder().encodeToString(ca.encoded)

    private fun site(
        server: AuthServer = AuthServer(names = listOf("radius.gecko-a.lab"), caSPKIHashes = listOf(caHash), caCertificates = listOf(caB64)),
        methods: List<EAPMethodSpec> = listOf(EAPMethodSpec("peap", listOf("mschapv2")))
    ) = GeoCertificate(
        schemaVersion = 3, certificateId = "lab-eduroam",
        wifi = WiFiIdentity(ssid = "eduroam-lab", authModeNames = listOf("wpa2-enterprise"),
            enterprise = EnterpriseIdentity("eduroam", listOf(AAADomain(listOf("gecko-a.lab", "*.gecko-a.lab"), methods, listOf(server))))),
        notValidAfter = "2099-01-01T00:00:00Z"
    )

    @Test
    fun siteRegistrationForTheRealm_givesPins() {
        val pins = (AuthenticatedEapPins.fromSiteCertificate(site(), "gecko-a.lab") as PinResult.Ok).pins
        assertEquals(listOf(ca), pins.caCertificates)
        assertEquals(listOf("radius.gecko-a.lab"), pins.serverNames)
        assertEquals("anonymous@gecko-a.lab", pins.outerIdentity)
        assertEquals(PinSource.SiteCertificate("lab-eduroam"), pins.source)
        assertEquals("eduroam", pins.federation)
    }

    @Test
    fun subrealm_usesTheUsersOwnRealm() {
        val pins = (AuthenticatedEapPins.fromSiteCertificate(site(), "staff.gecko-a.lab") as PinResult.Ok).pins
        assertEquals("staff.gecko-a.lab", pins.realm)
    }

    @Test
    fun visitorRealm_givesNoSitePins() = rejected(AuthenticatedEapPins.fromSiteCertificate(site(), "homeuni.test"), "no servers for realm")

    @Test
    fun caHashWithoutCertificate_givesNothingToPin() = rejected(
        AuthenticatedEapPins.fromSiteCertificate(site(AuthServer(names = listOf("radius.gecko-a.lab"), caSPKIHashes = listOf(caHash))), "gecko-a.lab"),
        "nothing to pin")

    @Test
    fun caCertificateWhoseKeyIsNotPinned_isIgnored() = rejected(
        AuthenticatedEapPins.fromSiteCertificate(site(AuthServer(names = listOf("radius.gecko-a.lab"), caSPKIHashes = listOf("other"), caCertificates = listOf(caB64))), "gecko-a.lab"),
        "nothing to pin")

    @Test
    fun unsupportedSiteMethod_givesNoPins() = rejected(
        AuthenticatedEapPins.fromSiteCertificate(site(methods = listOf(EAPMethodSpec("eap-tls"))), "gecko-a.lab"),
        "no EAP method")
}
