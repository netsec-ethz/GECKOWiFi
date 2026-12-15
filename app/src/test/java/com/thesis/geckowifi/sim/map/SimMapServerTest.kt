package com.thesis.geckowifi.sim.map

import com.thesis.geckowifi.data.remote.GeckoResponse
import com.thesis.geckowifi.data.remote.MapHeadAnswer
import com.thesis.geckowifi.enterprise.RealmFetch
import com.thesis.geckowifi.sim.certs.RealmRecordBuilder
import com.thesis.geckowifi.sim.certs.geoCert
import com.thesis.geckowifi.sim.certs.parseGeoCert
import com.thesis.geckowifi.sim.clock.MutableClock
import com.thesis.geckowifi.sim.pki.TestPki
import com.thesis.geckowifi.verification.GeoQueryEncoder
import com.thesis.geckowifi.verification.coversLocation
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.time.Duration
import java.time.Instant
import kotlin.random.Random

/**
 * The fake map server's answers go through the app's real clients and
 * verifiers (GeckoClient, RealmRecordClient): honest answers verify, for
 * random maps and queries, and every attack is rejected for its own reason.
 */
class SimMapServerTest {

    private val clock = MutableClock()
    private val map = SimMapServer(clock)
    private val encoder = GeoQueryEncoder()

    @Before fun setUp() { map.start() }
    @After fun tearDown() = map.close()

    // ---- location tree ----

    @Test
    fun `an empty map verifies and lists nothing`() {
        assertEquals(emptyList<String>(), ids(lookup(ZRH_LAT, ZRH_LNG)))
    }

    @Test
    fun `a certificate is found where it is registered and nowhere else`() {
        map.register(cafe)
        assertEquals(listOf("cafe"), ids(lookup(ZRH_LAT, ZRH_LNG)))
        assertEquals(listOf("cafe"), ids(lookup(ZRH_LAT + 0.0003, ZRH_LNG, radius = 0)))
        assertEquals(emptyList<String>(), ids(lookup(ZRH_LAT + 0.02, ZRH_LNG)))
    }

    @Test
    fun `altitude ranges are respected`() {
        map.register(geoCert("roof") { square(ZRH_LAT, ZRH_LNG, 100.0, minAltitude = 480.0, maxAltitude = 500.0); wifi { ssid = "Roof" } })
        assertEquals(listOf("roof"), ids(lookup(ZRH_LAT, ZRH_LNG, altitude = 490.0)))
        assertEquals(emptyList<String>(), ids(lookup(ZRH_LAT, ZRH_LNG, altitude = 420.0)))
        assertEquals("no altitude means every altitude", listOf("roof"), ids(lookup(ZRH_LAT, ZRH_LNG, altitude = null)))
    }

    @Test
    fun `only WiFi certificates come with bodies`() {
        map.register(cafe)
        map.register(geoCert("shop") { square(ZRH_LAT, ZRH_LNG, 100.0); extension("shop") })
        val answer = lookup(ZRH_LAT, ZRH_LNG)
        assertEquals(listOf("cafe"), ids(answer))
    }

    @Test
    fun `a large polygon is found inside and not outside`() {
        map.register(geoCert("airport") {
            area(listOf(8.515 to 47.36, 8.565 to 47.36, 8.565 to 47.39, 8.515 to 47.39), 200.0, 700.0)
            wifi { ssid = "Airport" }
        })
        assertEquals(listOf("airport"), ids(lookup(47.37, 8.53, altitude = 450.0)))
        assertEquals(emptyList<String>(), ids(lookup(47.40, 8.53, altitude = 450.0)))
    }

    @Test
    fun `changes take effect at the next release, and every release is in the log`() {
        map.register(cafe)
        assertEquals(listOf("cafe"), ids(lookup(ZRH_LAT, ZRH_LNG)))
        clock.advance(Duration.ofHours(1))
        map.revoke(cafe)
        assertEquals(emptyList<String>(), ids(lookup(ZRH_LAT, ZRH_LNG)))
        repeat(5) { i ->
            clock.advance(Duration.ofMinutes(10))
            map.register(geoCert("cafe-$i") { square(ZRH_LAT, ZRH_LNG, 100.0); wifi { ssid = "Cafe $i" } })
            assertEquals(i + 1, ids(lookup(ZRH_LAT, ZRH_LNG)).size)
        }
        assertEquals(7, map.releases.size)
        assertEquals(clock.millis(), (lookup(ZRH_LAT, ZRH_LNG) as GeckoResponse.Success).mapHeadMillis)
    }

    @Test
    fun `a replayed old release still verifies (freshness is off by default)`() {
        map.register(cafe)
        map.release()
        val first = clock.millis()
        clock.advance(Duration.ofDays(30))
        map.revoke(cafe)
        map.release()

        map.behaviour = MapBehaviour.Replay(0)
        val replayed = lookup(ZRH_LAT, ZRH_LNG) as GeckoResponse.Success
        assertEquals("the revoked certificate is back", listOf("cafe"), ids(replayed))
        assertEquals(first, replayed.mapHeadMillis)
    }

    @Test
    fun `the map head endpoint names the same map as the answers`() = runBlocking {
        map.register(cafe)
        val answer = lookup(ZRH_LAT, ZRH_LNG) as GeckoResponse.Success
        val head = map.mapServer().lookupClient(null).currentMapHead()
        assertTrue(head is MapHeadAnswer.Current)
        assertEquals(answer.mapRootHash, (head as MapHeadAnswer.Current).rootHashBase64)
    }

    @Test
    fun `random maps and queries verify, and nothing covering the place is missing`() {
        val random = Random(20261215)
        val certs = (0 until 40).map { i ->
            val lat = ZRH_LAT + random.nextDouble(-0.01, 0.01)
            val lng = ZRH_LNG + random.nextDouble(-0.015, 0.015)
            val low = random.nextDouble(300.0, 600.0)
            geoCert("random-$i") {
                square(lat, lng, random.nextDouble(10.0, 500.0), minAltitude = low, maxAltitude = low + random.nextDouble(5.0, 300.0))
                wifi { ssid = "Net $i" }
            }
        }
        certs.forEach(map::register)
        val parsed = certs.map { parseGeoCert(it)!! }

        repeat(60) {
            val lat = ZRH_LAT + random.nextDouble(-0.012, 0.012)
            val lng = ZRH_LNG + random.nextDouble(-0.017, 0.017)
            val radius = random.nextInt(0, 254)
            val altitude = if (random.nextBoolean()) random.nextDouble(300.0, 900.0) else null
            val found = ids(lookup(lat, lng, radius, altitude)).toSet()
            if (altitude == null) {
                val expected = parsed.filter { it.coversLocation(lat, lng, 0) }.map { it.certificateId }
                assertTrue("missing ${expected - found} at $lat,$lng r=$radius", found.containsAll(expected))
            }
        }
    }

    // ---- attacks and failures on /v1/query ----

    @Test
    fun `every attack on a lookup is a proof failure for its own reason`() {
        map.register(cafe)
        val cases = listOf(
            MapBehaviour.WrongKey to "signature on the SMH",
            MapBehaviour.WrongVersion to "map version 2",
            MapBehaviour.BrokenConsistency to "signature on the SCH",
            MapBehaviour.TamperedTree to "root hash",
            MapBehaviour.WithholdCertificate("cafe") to "withheld",
            MapBehaviour.ExtraCertificate(geoCert("intruder") { square(ZRH_LAT, ZRH_LNG, 50.0); wifi { ssid = "Cafe" } }) to "not contained",
            MapBehaviour.RelabelTypes to "listed under types",
            MapBehaviour.HideNode to "did not include all nodes",
            MapBehaviour.DuplicateNode to "same bit string"
        )
        for ((behaviour, reason) in cases) {
            map.behaviour = behaviour
            val answer = lookup(ZRH_LAT, ZRH_LNG)
            assertTrue("$behaviour gave $answer", answer is GeckoResponse.ProofFailure)
            assertTrue("$behaviour failed for: ${(answer as GeckoResponse.ProofFailure).cause}", reason in answer.cause)
        }
    }

    @Test
    fun `transport failures are Unreachable, not proof failures`() {
        for (behaviour in listOf(MapBehaviour.Unreachable, MapBehaviour.Http(500), MapBehaviour.Malformed, MapBehaviour.Oversized)) {
            map.behaviour = behaviour
            val answer = lookup(ZRH_LAT, ZRH_LNG)
            assertTrue("$behaviour gave $answer", answer is GeckoResponse.Unreachable)
        }
    }

    @Test
    fun `a wrong key on the map head endpoint is a proof failure`() = runBlocking {
        map.behaviour = MapBehaviour.WrongKey
        assertTrue(map.mapServer().lookupClient(null).currentMapHead() is MapHeadAnswer.ProofFailure)
    }

    // ---- named tree ----

    @Test
    fun `realm records verify, with siblings, and absence is proven`() = runBlocking {
        val ca = TestPki.ca("Home University CA").certificate
        val until = Instant.parse("2030-01-01T00:00:00Z")
        val eth = listOf(
            RealmRecordBuilder.record("eduroam", "ethz.ch", listOf(ca), listOf("radius.ethz.ch"), until),
            RealmRecordBuilder.record("eduroam", "ethz.ch", listOf(ca), listOf("radius2.ethz.ch"), until, displayName = "ETH second server")
        )
        eth.forEach(map::putRecord)
        (1..20).forEach { map.putRecord(RealmRecordBuilder.record("eduroam", "uni$it.example", listOf(ca), listOf("r.uni$it.example"), until)) }

        val client = map.mapServer().realmClient(null)
        val fetched = client.fetch("ETHZ.ch")
        assertTrue("$fetched", fetched is RealmFetch.Fetched)
        assertEquals(2, (fetched as RealmFetch.Fetched).answer.records.size)

        val absent = client.fetch("absent.example")
        assertTrue("$absent", absent is RealmFetch.Fetched)
        assertEquals(0, (absent as RealmFetch.Fetched).answer.records.size)
    }

    @Test
    fun `every attack on realm records is rejected`() = runBlocking {
        val ca = TestPki.ca("Home University CA").certificate
        val until = Instant.parse("2030-01-01T00:00:00Z")
        map.putRecord(RealmRecordBuilder.record("eduroam", "ethz.ch", listOf(ca), listOf("radius.ethz.ch"), until))
        map.putRecord(RealmRecordBuilder.record("eduroam", "uzh.ch", listOf(ca), listOf("radius.uzh.ch"), until))
        val client = map.mapServer().realmClient(null)

        for (behaviour in listOf(MapBehaviour.WrongKey, MapBehaviour.WrongVersion, MapBehaviour.NamedWrongRecord,
            MapBehaviour.NamedDropRecord, MapBehaviour.NamedFakeAbsence)) {
            map.behaviour = behaviour
            val answer = client.fetch("ethz.ch")
            assertTrue("$behaviour gave $answer", answer is RealmFetch.ProofFailure)
        }
        map.behaviour = MapBehaviour.Http(404)
        val old = client.fetch("ethz.ch")
        assertTrue("$old", old is RealmFetch.Unreachable && "404" in old.cause)

        // Consistency isn't checked by fetch (it is on every use, via RealmAnswer.verify); only the signature here.
        map.behaviour = MapBehaviour.Honest
        if (client.fetch("ethz.ch") !is RealmFetch.Fetched) fail("honest answer rejected")
    }

    // ---- helpers ----

    private fun lookup(lat: Double, lng: Double, radius: Int = 20, altitude: Double? = 450.0): GeckoResponse = runBlocking {
        val (min, max) = encoder.altitudeBounds(altitude, 10)
        map.mapServer().lookupClient(null).queryLocation(encoder.encodeQuery(lat, lng, radius), min, max)
    }

    private fun ids(answer: GeckoResponse): List<String> {
        assertTrue("expected a verified answer, got $answer", answer is GeckoResponse.Success)
        return (answer as GeckoResponse.Success).certificates.map { it.certificateId }.sorted()
    }

    private companion object {
        const val ZRH_LAT = 47.3769
        const val ZRH_LNG = 8.5417
        val cafe = geoCert("cafe") { square(ZRH_LAT, ZRH_LNG, 100.0); wifi { ssid = "Cafe" } }
    }
}
