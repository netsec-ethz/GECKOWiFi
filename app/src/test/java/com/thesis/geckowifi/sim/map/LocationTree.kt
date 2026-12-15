package com.thesis.geckowifi.sim.map

import com.thesis.geckowifi.geopki.bitstring.ROOT_NODE
import com.thesis.geckowifi.geopki.bitstring.RawBitStringPair
import com.thesis.geckowifi.geopki.bitstring.RawXYBitString
import com.thesis.geckowifi.geopki.bitstring.XY_BITS
import com.thesis.geckowifi.geopki.bitstring.Z_BITS
import com.thesis.geckowifi.geopki.bitstring.bitString
import com.thesis.geckowifi.geopki.bitstring.parentPair
import com.thesis.geckowifi.geopki.bitstring.xyLeftChildPair
import com.thesis.geckowifi.geopki.bitstring.xyRightChildPair
import com.thesis.geckowifi.geopki.bitstring.zLeftChildPair
import com.thesis.geckowifi.geopki.bitstring.zRightChildPair
import okio.ByteString.Companion.toByteString
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import geopki.Node as ProtoNode

/**
 * The map server's location tree (geopki `pkg/crypto/node.go`, map version 2+),
 * built on the server side: a sparse Merkle tree over (xy ≤ 51 bits, z ≤ 15
 * bits) cells, with each certificate's entries at the cells covering its area.
 *
 * Hashing is written here independently of the client's `Node.hash()`, so
 * that the conformance test against the real server's golden answers checks
 * it, and the round trip through the client's verifier checks the two agree.
 *
 * [opaque] holds subtrees known only by their hash (from a pruned real
 * answer); used by the conformance test, never served.
 */
class LocationTree(
    cells: Map<RawBitStringPair, List<ByteArray>>,
    private val opaque: Map<RawBitStringPair, ByteArray> = emptyMap()
) {
    private val entries: Map<RawBitStringPair, List<ByteArray>> =
        cells.filterValues { it.isNotEmpty() }.mapValues { (_, e) -> e.sortedWith(UNSIGNED) }

    /** Every node that isn't empty: cells, opaque subtrees and their ancestors, and the root. */
    private val nodes: Set<RawBitStringPair> = buildSet {
        add(ROOT_NODE)
        for (pair in entries.keys + opaque.keys) {
            var p = pair
            while (add(p) && !p.isRootPair()) p = p.parentPair()
        }
    }

    private val hashes = HashMap<RawBitStringPair, ByteArray>()

    val nodeCount: Int get() = nodes.size

    fun rootHash(): ByteArray = hash(ROOT_NODE)

    fun hash(pair: RawBitStringPair): ByteArray {
        opaque[pair]?.let { return it }
        if (pair !in nodes) return DEFAULT_HASH
        return hashes.getOrPut(pair) {
            val own = entries[pair].orEmpty()
            if (pair.xyBitStringLen == XY_BITS && pair.zBitStringLen == Z_BITS) {
                sha256(byteArrayOf(0x02), *own.toTypedArray())
            } else {
                val (xyL, xyR) = xyChildren(pair)
                val (zL, zR) = zChildren(pair)
                val children = listOf(xyL, xyR, zL, zR).map { it?.let(::hash) ?: DEFAULT_HASH }
                val suffix = if (own.isEmpty()) emptyArray() else arrayOf(sha256(*own.toTypedArray()))
                sha256(byteArrayOf(0x03), *children.toTypedArray(), *suffix)
            }
        }
    }

    /** The entries stored at [pair] (sorted), empty if none. */
    fun entriesAt(pair: RawBitStringPair): List<ByteArray> = entries[pair].orEmpty()

    /**
     * The nodes to send for a query: for every queried xy cell, the nodes on
     * the path to it with their z-subtrees that touch the altitude range, and
     * the whole subtree under the cell (again only z-subtrees that touch the
     * range). Mirrors what the client's `pathIsComplete` requires. Every
     * non-empty child that isn't sent is given as an explicit hash.
     */
    fun answer(xyCells: List<RawXYBitString>, minAltitude: Int, maxAltitude: Int): Answer {
        require(opaque.isEmpty()) { "a tree with opaque subtrees can't answer queries" }
        val sent = LinkedHashSet<RawBitStringPair>()
        fun zPart(pair: RawBitStringPair) {
            if (!sent.add(pair)) return
            zChildren(pair).toList().filterNotNull()
                .filter { it in nodes && it.touches(minAltitude, maxAltitude) }
                .forEach(::zPart)
        }
        fun subtree(pair: RawBitStringPair) {
            zPart(pair)
            xyChildren(pair).toList().filterNotNull().filter { it in nodes }.forEach(::subtree)
        }
        for (cell in xyCells) {
            var cur = ROOT_NODE
            var reached = true
            for (i in 0 until cell.xyBitStringLen) {
                zPart(cur)
                val bit = (cell.xyBitString shr (63 - i)) and 1uL
                val (l, r) = xyChildren(cur)
                val next = (if (bit == 0uL) l else r)!!
                if (next !in nodes) {
                    reached = false
                    break
                }
                cur = next
            }
            if (reached) subtree(cur)
        }
        return Answer(sent.toList())
    }

    /** Nodes to send, as an ordered list; turned into protobuf by [toProto]. */
    inner class Answer(val pairs: List<RawBitStringPair>) {
        fun toProto(
            pairs: List<RawBitStringPair> = this.pairs,
            extraEntries: Map<RawBitStringPair, List<ByteArray>> = emptyMap()
        ): List<ProtoNode> {
            val sentSet = pairs.toSet()
            fun explicit(child: RawBitStringPair?) =
                child?.takeIf { it in nodes && it !in sentSet }?.let { hash(it).toByteString() }
            return pairs.map { pair ->
                val (xyL, xyR) = xyChildren(pair)
                val (zL, zR) = zChildren(pair)
                ProtoNode(
                    geopki_XYBitString = pair.xyBitString.toLong(),
                    XYBitStringLen = pair.xyBitStringLen,
                    ZBitString = pair.zBitString.toInt(),
                    ZBitStringLen = pair.zBitStringLen,
                    XYLeftChildHash = explicit(xyL),
                    XYRightChildHash = explicit(xyR),
                    ZLeftChildHash = explicit(zL),
                    ZRightChildHash = explicit(zR),
                    Entries = (entriesAt(pair) + extraEntries[pair].orEmpty()).map { it.toByteString() }
                )
            }
        }

        /** The answer with [pair] (and whatever was sent under it) replaced by its hash in the parent. */
        fun withHidden(pair: RawBitStringPair): List<RawBitStringPair> {
            require(!pair.isRootPair()) { "can't hide the root" }
            return pairs.filterNot { it.isUnder(pair) }
        }
    }

    companion object {
        val DEFAULT_HASH: ByteArray = sha256(byteArrayOf(0x00))

        fun xyChildren(pair: RawBitStringPair): Pair<RawBitStringPair?, RawBitStringPair?> =
            if (pair.zBitStringLen == 0 && pair.xyBitStringLen < XY_BITS) pair.xyLeftChildPair() to pair.xyRightChildPair()
            else null to null

        fun zChildren(pair: RawBitStringPair): Pair<RawBitStringPair?, RawBitStringPair?> =
            if (pair.zBitStringLen < Z_BITS) pair.zLeftChildPair() to pair.zRightChildPair() else null to null

        /** Same test as the client's `isZComplete`: the z cell's range meets [min, max]. */
        fun RawBitStringPair.touches(min: Int, max: Int): Boolean {
            val z = rawZ.bitString()
            return min <= z.zMax().toInt() && max >= z.zMin.toInt()
        }

        fun RawBitStringPair.isRootPair() = xyBitStringLen == 0 && zBitStringLen == 0

        /** Whether this node is [ancestor] or below it. */
        fun RawBitStringPair.isUnder(ancestor: RawBitStringPair): Boolean {
            var p = this
            while (true) {
                if (p == ancestor) return true
                if (p.isRootPair()) return false
                p = p.parentPair()
            }
        }

        internal fun sha256(vararg parts: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").run {
            parts.forEach { update(it) }
            digest()
        }

        internal val UNSIGNED: Comparator<ByteArray> = Comparator { a, b ->
            for (i in 0 until minOf(a.size, b.size)) {
                val c = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
                if (c != 0) return@Comparator c
            }
            a.size - b.size
        }

        /** `len(type) | type | SHA-256(certificate)`: a certificate's entry for one type. */
        fun entry(type: String, certificate: ByteArray): ByteArray {
            val name = type.toByteArray(Charsets.UTF_8)
            return ByteArrayOutputStream().apply {
                write(name.size)
                write(name)
                write(sha256(certificate))
            }.toByteArray()
        }
    }
}
