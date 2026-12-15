package com.thesis.geckowifi.sim.map

import com.thesis.geckowifi.sim.map.LocationTree.Companion.sha256

/**
 * The append-only log of signed map heads (Trillian on the real server): an
 * RFC 6962 Merkle tree over `leafHash(signed map head bytes)` of every
 * release. Produces tree heads and inclusion proofs (audit paths, leaf
 * first), the producing side of the client's `rootFromInclusionProof`.
 */
class ConsistencyLog {
    private val leaves = ArrayList<ByteArray>()

    val size: Int get() = leaves.size

    /** Appends a signed map head (its protobuf bytes); returns its index. */
    fun append(signedMapHead: ByteArray): Int {
        leaves += sha256(byteArrayOf(0x00), signedMapHead)
        return leaves.size - 1
    }

    /** The tree head over the first [n] entries. */
    fun root(n: Int = size): ByteArray {
        require(n in 1..size) { "log has $size entries, asked for $n" }
        return mth(0, n)
    }

    /** The audit path of entry [index] in the tree of the first [n] entries. */
    fun inclusionProof(index: Int, n: Int = size): List<ByteArray> {
        require(index in 0 until n && n <= size)
        return path(index, 0, n)
    }

    private fun mth(from: Int, to: Int): ByteArray {
        val n = to - from
        if (n == 1) return leaves[from]
        val k = largestPowerOfTwoBelow(n)
        return sha256(byteArrayOf(0x01), mth(from, from + k), mth(from + k, to))
    }

    private fun path(m: Int, from: Int, to: Int): List<ByteArray> {
        val n = to - from
        if (n == 1) return emptyList()
        val k = largestPowerOfTwoBelow(n)
        return if (m < k) path(m, from, from + k) + mth(from + k, to)
        else path(m - k, from + k, to) + mth(from, from + k)
    }

    private fun largestPowerOfTwoBelow(n: Int): Int = Integer.highestOneBit(n - 1)
}
