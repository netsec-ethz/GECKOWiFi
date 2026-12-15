package com.thesis.geckowifi.sim.map

import com.thesis.geckowifi.geopki.bitstring.RawBitStringPair
import com.thesis.geckowifi.geopki.bitstring.RawXYBitString
import com.thesis.geckowifi.geopki.bitstring.RawZBitString
import com.thesis.geckowifi.geopki.bitstring.xyLeftChildPair
import com.thesis.geckowifi.geopki.bitstring.xyRightChildPair
import com.thesis.geckowifi.geopki.bitstring.zLeftChildPair
import com.thesis.geckowifi.geopki.bitstring.zRightChildPair
import com.thesis.geckowifi.geopki.crypto.leafHash
import com.thesis.geckowifi.geopki.crypto.nodeHash
import com.thesis.geckowifi.geopki.crypto.rootFromInclusionProof
import com.thesis.geckowifi.sim.map.NamedTree.KeyBytes
import com.thesis.geckowifi.verification.golden.GoldenVectors
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64
import geopki.NamedResponse as ProtoNamedResponse
import geopki.Response as ProtoResponse

/**
 * The fake map server's hashing against the real geopki server's: the golden
 * answers (`golden/golden.json`, from `lab/golden/regen.sh`) are rebuilt with
 * the fake's own tree code and must give the roots the real server signed.
 * Placement (which cells hold a certificate) isn't covered: the fake has its own.
 */
class MapConformanceTest {

    private val golden = GoldenVectors.golden

    @Test
    fun `the location tree hashes like geopki`() {
        val valid = golden.proofs.filter { it.accept && it.name.endsWith("/valid") }
        assertTrue(valid.size >= 20)
        for (vector in valid) {
            val response = ProtoResponse.ADAPTER.decode(Base64.getDecoder().decode(vector.responseB64))
            val cells = HashMap<RawBitStringPair, List<ByteArray>>()
            val opaque = HashMap<RawBitStringPair, ByteArray>()
            for (n in response.Nodes) {
                val pair = RawBitStringPair(
                    RawXYBitString(n.geopki_XYBitString.toULong(), n.XYBitStringLen),
                    RawZBitString(n.ZBitString.toUShort(), n.ZBitStringLen)
                )
                cells[pair] = n.Entries.map { it.toByteArray() }
                fun hidden(child: () -> RawBitStringPair, hash: okio.ByteString?) {
                    if (hash != null) opaque[child()] = hash.toByteArray()
                }
                hidden({ pair.xyLeftChildPair() }, n.XYLeftChildHash)
                hidden({ pair.xyRightChildPair() }, n.XYRightChildHash)
                hidden({ pair.zLeftChildPair() }, n.ZLeftChildHash)
                hidden({ pair.zRightChildPair() }, n.ZRightChildHash)
            }
            val rebuilt = LocationTree(cells, opaque)
            assertArrayEquals(vector.name, response.geopki_SignedMapHead!!.RootHash.toByteArray(), rebuilt.rootHash())
        }
    }

    @Test
    fun `the named tree hashes like geopki`() {
        val valid = golden.named.filter { it.accept }
        assertTrue(valid.isNotEmpty())
        for (vector in valid) {
            val response = ProtoNamedResponse.ADAPTER.decode(Base64.getDecoder().decode(vector.responseB64))
            val key = NamedTree.key(vector.type, vector.queriedName)
            val records = response.Records.map { LocationTree.sha256(it.toByteArray()) }
            // Fold the real server's siblings with the fake's own leaf, inner and empty hashes.
            var h = if (records.isEmpty()) NamedTree.EMPTY[NamedTree.DEPTH] else NamedTree.leafHash(key, records)
            val proof = response.Proof!!
            var next = proof.Siblings.size - 1
            for (d in NamedTree.DEPTH - 1 downTo 0) {
                val sibling = if (NamedTree.bit(proof.Bitmap.toByteArray(), d) == 1) proof.Siblings[next--].toByteArray() else NamedTree.EMPTY[d + 1]
                h = if (NamedTree.bit(key, d) == 0) NamedTree.inner(h, sibling) else NamedTree.inner(sibling, h)
            }
            assertArrayEquals(vector.name, response.geopki_SignedMapHead!!.NamedRootHash.toByteArray(), h)
        }
    }

    @Test
    fun `the named tree's proofs fold back to its root`() {
        val leaves = (0 until 50).associate { KeyBytes(NamedTree.key("realm", "uni$it.example")) to listOf(LocationTree.sha256(byteArrayOf(it.toByte()))) }
        val tree = NamedTree(leaves)
        val root = tree.rootHash()
        for (name in listOf("uni0.example", "uni17.example", "uni49.example", "absent.example")) {
            val key = NamedTree.key("realm", name)
            val proof = tree.proof(key)
            val records = leaves[KeyBytes(key)].orEmpty()
            val folded = com.thesis.geckowifi.geopki.crypto.NamedProof(proof.bitmap, proof.siblings)
                .rootFor(com.thesis.geckowifi.geopki.crypto.namedKey("realm", name), records)
            assertArrayEquals(name, root, folded)
        }
    }

    @Test
    fun `the consistency log's proofs are RFC 6962`() {
        val log = ConsistencyLog()
        val heads = (0 until 13).map { "head $it".toByteArray() }
        heads.forEach { log.append(it) }
        for (n in 1..13) {
            for (i in 0 until n) {
                val root = rootFromInclusionProof(i.toLong(), n.toLong(), leafHash(heads[i]), log.inclusionProof(i, n))
                assertArrayEquals("leaf $i of $n", log.root(n), root)
            }
        }
        // The two-leaf root by hand.
        assertArrayEquals(nodeHash(leafHash(heads[0]), leafHash(heads[1])), log.root(2))
        assertEquals(13, log.size)
    }
}
