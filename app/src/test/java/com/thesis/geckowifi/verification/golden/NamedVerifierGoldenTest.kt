package com.thesis.geckowifi.verification.golden

import com.thesis.geckowifi.enterprise.AuthenticatedEapPins
import com.thesis.geckowifi.enterprise.PinResult
import com.thesis.geckowifi.enterprise.RealmAnswer
import com.thesis.geckowifi.geopki.crypto.ensureNamedConsistency
import com.thesis.geckowifi.geopki.crypto.verifyNamedResponse
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized
import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import geopki.NamedResponse as ProtoNamedResponse

/**
 * The named-tree verifier against geopki's own (cmd/golden-dump, `-named`):
 * the same answers accepted, with the same records, and every mutation
 * (flipped map head, record, sibling, bitmap; a dropped record; map version 2;
 * a wrong name) rejected. Calls the same two functions [RealmAnswer.verify] does.
 */
@RunWith(Parameterized::class)
class NamedVerifierGoldenTest(private val v: NamedVector, @Suppress("unused") private val name: String) {

    companion object {
        @JvmStatic
        @Parameterized.Parameters(name = "{1}")
        fun data(): List<Array<Any>> = GoldenVectors.golden.named.map { arrayOf(it, it.name) }

        private val publicKey by lazy {
            KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(GoldenVectors.publicKeyDer))
        }
    }

    @Test
    fun matchesReference() {
        val result = runCatching {
            val response = ProtoNamedResponse.ADAPTER.decode(GoldenVectors.b64(v.responseB64))
            val answer = verifyNamedResponse(response, v.type, v.queriedName, publicKey)
            ensureNamedConsistency(response, publicKey)
            answer
        }
        if (v.accept) {
            val answer = result.getOrElse { throw AssertionError("reference accepts, port rejects: ${it.message}", it) }
            assertEquals("record hashes", v.recordHashes.sorted(),
                answer.records.map { Base64.getEncoder().encodeToString(it.hash) }.sorted())
        } else if (result.isSuccess) {
            fail("reference rejects (${v.err}), port accepts")
        }
    }
}

/** The accepted ETH answer all the way to pins, per federation: what a visitor from ethz.ch gets. */
class NamedGoldenPinsTest {
    private val eth = GoldenVectors.golden.named.single { it.name == "realm/ethz.ch/valid" }
    private val publicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(GoldenVectors.publicKeyDer))

    @Test
    fun ethRecord_givesEthsServerInEachFederation() {
        val answer = RealmAnswer.verify(GoldenVectors.b64(eth.responseB64), "ethz.ch", publicKey)
        assertEquals(setOf("eduroam", "govroam"), answer.federations.toSet())
        val at = answer.records.minOf { it.notValidAfter }.minusSeconds(86_400)
        for (federation in listOf("eduroam", "govroam")) {
            val pins = (AuthenticatedEapPins.fromRealmAnswer(answer, federation, "ethz.ch", at) as PinResult.Ok).pins
            assertEquals(listOf("radius-service.ethz.ch"), pins.serverNames)
            assertEquals(2, pins.caCertificates.size)
            assertEquals("anonymous@ethz.ch", pins.outerIdentity)
        }
    }

    @Test
    fun absentRealm_isProvenEmpty() {
        val absent = GoldenVectors.golden.named.single { it.name == "realm/absent.example/valid" }
        assertTrue(RealmAnswer.verify(GoldenVectors.b64(absent.responseB64), "absent.example", publicKey).records.isEmpty())
    }
}
