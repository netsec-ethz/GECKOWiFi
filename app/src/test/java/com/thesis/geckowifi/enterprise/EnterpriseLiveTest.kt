package com.thesis.geckowifi.enterprise

import com.thesis.geckowifi.data.model.VerificationState
import com.thesis.geckowifi.data.model.AdvertisedSecurity
import com.thesis.geckowifi.data.model.WiFiAuthMode
import com.thesis.geckowifi.data.remote.GeckoClient
import com.thesis.geckowifi.verification.CertProbe
import com.thesis.geckowifi.verification.DecisionCache
import com.thesis.geckowifi.verification.GeoQueryEncoder
import com.thesis.geckowifi.verification.LookupStatus
import com.thesis.geckowifi.verification.VerificationEngine
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.net.InetSocketAddress
import java.net.Socket

/**
 * The enterprise path against the live lab servers: the map server knows
 * `eduroam-lab` at the lab location,
 * and its named tree holds the visitors' realm records (map version 3), which
 * verify against the pinned server key. Skipped unless the map server is
 * reachable at the device flavor's address, or at GECKO_LAB_HOST; the realm
 * test also unless the map server serves named records.
 */
class EnterpriseLiveTest {
    private val eth = Pair(47.3763, 8.5480) // ETH main building, inside the lab area
    private val host = System.getenv("GECKO_LAB_HOST") ?: "192.168.137.1"

    private fun reachable(port: Int) = runCatching {
        Socket().use { it.connect(InetSocketAddress(host, port), 1500) }
    }.isSuccess

    private fun engine() = VerificationEngine(GeckoClient(baseUrl = "http://$host:1234"), CertProbe(), DecisionCache(), GeoQueryEncoder())

    /**
     * The whole lookup of the home list: proof verified over every certificate
     * of the area, also those of other kinds the server holds, and the lab's
     * WiFi certificates read from extensions.wifi. Others may be
     * registered in the area too.
     */
    @Test
    fun lookupAtTheLab_returnsTheWifiCertificates() = runTest {
        assumeTrue("map server not reachable", reachable(1234))
        val lookup = engine().registeredHere(eth.first, eth.second, null, 253)
        assertEquals(LookupStatus.OK, lookup.status)
        val ids = lookup.certificates.map { it.certificateId }.toSet()
        val lab = setOf("mango-a", "eduroam-lab-sp", "ethz-eduroam-2026a", "eth-visitors-2026a")
        assertTrue("missing ${lab - ids}", ids.containsAll(lab))
        assertTrue(lookup.certificates.all { it.isEvaluable() && it.subject?.id?.isNotEmpty() == true })
    }

    /**
     * An aging saved answer is confirmed by the signed map head alone. Its
     * root hash must be the one the full answer was proven against, and verify
     * against the pinned key.
     */
    @Test
    fun mapHead_hasTheRootHashOfTheFullAnswer() = runTest {
        assumeTrue("map server not reachable", reachable(1234))
        val client = GeckoClient(baseUrl = "http://$host:1234")
        val lookup = VerificationEngine(client, CertProbe(), DecisionCache(), GeoQueryEncoder())
            .registeredHere(eth.first, eth.second, null, 50)
        assertEquals(LookupStatus.OK, lookup.status)
        val head = client.currentMapHead()
        assertTrue("map head: $head", head is com.thesis.geckowifi.data.remote.MapHeadAnswer.Current)
        assertEquals(lookup.mapRootHash, (head as com.thesis.geckowifi.data.remote.MapHeadAnswer.Current).rootHashBase64)
    }

    @Test
    fun siteQuery_findsTheRegisteredSite() = runTest {
        assumeTrue("map server not reachable", reachable(1234))
        val engine = engine()
        val site = engine.checkAdvertisedSite("live", "eduroam-lab", AdvertisedSecurity(setOf(WiFiAuthMode.WPA2_ENTERPRISE)), eth.first, eth.second, null, 50)
        assertEquals(site.result.reason, VerificationState.REGISTERED, site.result.state)
        assertEquals("eduroam-lab-sp", site.certificates.single().certificateId)
    }

    @Test
    fun openCloneOfTheSite_isConflict() = runTest {
        assumeTrue("map server not reachable", reachable(1234))
        val site = engine().checkAdvertisedSite("live", "eduroam-lab", AdvertisedSecurity(setOf(WiFiAuthMode.OPEN)), eth.first, eth.second, null, 50)
        assertEquals(VerificationState.CONFLICT, site.result.state)
    }

    @Test
    fun mapServesVerifiableRealmRecords() = runTest {
        assumeTrue("map server not reachable", reachable(1234))
        val client = RealmRecordClient(baseUrl = "http://$host:1234", network = null)
        val fetched = client.fetch("uni-wipkingen.ch")
        assumeTrue("map server doesn't serve realm records: $fetched", fetched !is RealmFetch.Unreachable)
        val answer = (fetched as? RealmFetch.Fetched)?.answer ?: throw AssertionError("fetch: $fetched")
        val pins = (AuthenticatedEapPins.fromRealmAnswer(answer, "eduroam-lab", "uni-wipkingen.ch") as? PinResult.Ok)?.pins
            ?: throw AssertionError("record rejected")
        assertEquals(listOf("radius-service.uni-wipkingen.ch"), pins.serverNames)
        // Same realm, other federation: its own record in the same answer.
        assertEquals(listOf("radius-gov.uni-wipkingen.ch"),
            (AuthenticatedEapPins.fromRealmAnswer(answer, "govroam", "uni-wipkingen.ch") as PinResult.Ok).pins.serverNames)
        // A realm without records: proven absent.
        val absent = client.fetch("other.test") as RealmFetch.Fetched
        assertTrue(absent.answer.records.isEmpty())
    }
}
