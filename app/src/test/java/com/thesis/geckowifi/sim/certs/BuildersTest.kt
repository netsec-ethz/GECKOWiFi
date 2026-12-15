package com.thesis.geckowifi.sim.certs

import com.thesis.geckowifi.data.model.GeoCertificateFormat
import com.thesis.geckowifi.data.model.PortalDomainRole
import com.thesis.geckowifi.geopki.crypto.NamedRecord
import com.thesis.geckowifi.geopki.crypto.certificateTypes
import com.thesis.geckowifi.sim.pki.TestPki
import com.thesis.geckowifi.verification.ObservedAuthServer
import com.thesis.geckowifi.verification.coversLocation
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.time.Instant

/**
 * The simulation's content builders produce what the real map server serves:
 * certificates the app's own reader understands, with the types the tree
 * lists them under, and keys that match what the app computes.
 */
class BuildersTest {

    private val genuine = TestPki.server("login.airport-wipkingen.com")
    private val pay = TestPki.server("pay.airport-wipkingen.com")

    @Test
    fun `a portal certificate reads back as built`() {
        val cert = parseGeoCert(geoCert("airport-free") {
            domain = "airport-wipkingen.com"
            square(lat = 47.3769, lng = 8.5417, sideMeters = 400.0)
            wifi {
                ssid = "Wipkingen Airport Free"
                authModes("open")
                portal {
                    primary("login.airport-wipkingen.com", genuine.certificate)
                    delegate("pay.airport-wipkingen.com", pay.certificate)
                }
            }
        })!!

        assertEquals("airport-free", cert.certificateId)
        assertEquals("Wipkingen Airport Free", cert.wifi.ssid)
        assertEquals(listOf("open"), cert.wifi.authModeNames)
        assertTrue("wifi is implemented, so not left in critical", cert.critical.isEmpty())
        assertTrue(cert.isEvaluable())
        val domains = cert.portal!!.domains
        assertEquals(listOf(PortalDomainRole.PRIMARY, PortalDomainRole.DELEGATE), domains.map { it.role })
        assertTrue(domains[0].accepts(TestPki.spkiSha256(genuine)))
        assertFalse(domains[0].accepts(TestPki.spkiSha256(pay)))
        assertTrue(cert.coversLocation(47.3769, 8.5417, 50))
        assertFalse(cert.coversLocation(47.40, 8.60, 50))
        assertTrue(cert.isValidAt(Instant.parse("2030-01-01T00:00:00Z")))
    }

    @Test
    fun `the builder writes the format of the lab's real certificates`() {
        // lab/certs/wipkingen-airport.json, rebuilt: both must read the same.
        val lab = File("../lab/certs/wipkingen-airport.json").readText()
        val labCert = GeoCertificateFormat.decode(Json { ignoreUnknownKeys = true; coerceInputValues = true },
            (Json.parseToJsonElement(lab) as JsonArray)[0].toString())!!

        val rebuilt = parseGeoCert(geoCert("wipkingen-airport-free-2026a") {
            domain = "airport-wipkingen.com"
            notValidAfter = Instant.parse("2031-09-26T15:28:00Z")
            area(listOf(8.515 to 47.36, 8.565 to 47.36, 8.565 to 47.39, 8.515 to 47.39), 200.0, 700.0)
            wifi {
                operator = "Airport Wipkingen"
                ssid = "Wipkingen Airport Free"
                authModes("open")
                portal {
                    domain("login.airport-wipkingen.com", "primary", listOf("gqrC/GBesSup6PcHUPHL8cSI65xvAvSIYJsdEExGbcM="))
                    domain("pay.airport-wipkingen.com", "delegate", listOf("s6RWzG2yYqPdUzZ8f3DKYxbcfkpQxzP/kJxTLYqXS9Y="))
                }
            }
        })!!

        assertEquals(labCert, rebuilt)
    }

    @Test
    fun `an enterprise certificate carries its aaa servers`() {
        val ca = TestPki.ca("Site CA")
        val cert = parseGeoCert(geoCert("eduroam-lab") {
            square(lat = 47.3769, lng = 8.5417, sideMeters = 400.0)
            wifi {
                ssid = "eduroam-lab"
                authModes("wpa2-enterprise", "wpa3-enterprise")
                enterprise("eduroam") { aaa("uni-wipkingen.ch", ca = ca.certificate, serverNames = listOf("radius.uni-wipkingen.ch")) }
            }
        })!!

        val enterprise = cert.wifi.enterprise!!
        assertEquals("eduroam", enterprise.federation)
        val server = enterprise.aaa.single().servers.single()
        assertEquals(listOf("radius.uni-wipkingen.ch"), server.names)
        assertEquals(listOf(ObservedAuthServer.spkiSha256(ca.certificate)), server.caSPKIHashes)
        assertEquals(listOf(TestPki.base64Der(ca.certificate)), server.caCertificates)
        assertTrue(enterprise.aaa.single().coversRealm("uni-wipkingen.ch"))
    }

    @Test
    fun `types are the extension names, as the tree lists them`() {
        val wifiOnly = geoCert("w") { wifi { ssid = "x"; authModes("open") } }
        val both = geoCert("wp") { wifi { ssid = "x"; authModes("open") }; extension("payment") }
        val shop = geoCert("s") { extension("shop") }
        val none = geoCert("n") { }

        assertEquals(setOf("wifi"), certificateTypes(wifiOnly))
        assertEquals(setOf("wifi", "payment"), certificateTypes(both))
        assertEquals(setOf("shop"), certificateTypes(shop))
        assertEquals(setOf(""), certificateTypes(none))
        assertNull("not a WiFi certificate", parseGeoCert(shop))
        assertNotNull(parseGeoCert(both))
    }

    @Test
    fun `fail-safe variants are expressible`() {
        val foreignCritical = parseGeoCert(geoCert("c") { critical += "teleport"; wifi { ssid = "x"; authModes("open") } })!!
        assertFalse("an unknown critical extension makes it unevaluable", foreignCritical.isEvaluable())

        val unknownMode = parseGeoCert(geoCert("m") { wifi { ssid = "x"; authModes("wpa9-quantum") } })!!
        assertEquals(listOf("wpa9-quantum"), unknownMode.wifi.authModeNames)

        assertThrows(IllegalArgumentException::class.java) { parseGeoCert(geoCert("v") { version = 2; wifi { ssid = "x" } }) }
        assertThrows(IllegalArgumentException::class.java) { parseGeoCert(geoCert("e") { wifi { version = 2; ssid = "x" } }) }

        val noPins = parseGeoCert(geoCert("p") { wifi { ssid = "x"; portal { domain("login.x.test", "primary", emptyList()) } } })!!
        assertFalse("a domain without pins accepts nothing", noPins.portal!!.domains.single().accepts(TestPki.spkiSha256(genuine)))
    }

    @Test
    fun `realm records parse as the named tree's records`() {
        val ca = TestPki.ca("Home CA")
        val bytes = RealmRecordBuilder.record(
            federation = "eduroam", realm = "uni-wipkingen.ch", cas = listOf(ca.certificate),
            names = listOf("radius.uni-wipkingen.ch"), expiresAt = Instant.parse("2027-01-01T00:00:00Z")
        )
        val record = NamedRecord.parse(bytes)
        assertEquals("realm", record.type)
        assertEquals("uni-wipkingen.ch", record.name)
        assertTrue(record.isValidAt(Instant.parse("2026-12-01T00:00:00Z")))
        assertFalse(record.isValidAt(Instant.parse("2027-02-01T00:00:00Z")))
        assertEquals(JsonPrimitive("eduroam"), (record.payload as kotlinx.serialization.json.JsonObject)["federation"])
    }

    @Test
    fun `test PKI chains validate, and only to their own CA`() {
        val at = Instant.parse("2026-12-15T12:00:00Z")
        val ca = TestPki.ca("Home CA")
        val rogueCa = TestPki.ca("Rogue CA")
        val leaf = TestPki.server("radius.uni-wipkingen.ch", issuer = ca)
        val rogue = TestPki.server("radius.uni-wipkingen.ch", issuer = rogueCa)

        assertTrue(TestPki.chainsTo(listOf(leaf.certificate), listOf(ca.certificate), at))
        assertFalse(TestPki.chainsTo(listOf(rogue.certificate), listOf(ca.certificate), at))
        assertFalse("outside its validity", TestPki.chainsTo(listOf(leaf.certificate), listOf(ca.certificate), Instant.parse("2045-01-01T00:00:00Z")))
        assertEquals(ObservedAuthServer.spkiSha256(leaf.certificate), TestPki.spkiSha256(leaf))
    }
}
