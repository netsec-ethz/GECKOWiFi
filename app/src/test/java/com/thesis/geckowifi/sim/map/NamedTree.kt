package com.thesis.geckowifi.sim.map

import com.thesis.geckowifi.sim.map.LocationTree.Companion.UNSIGNED
import com.thesis.geckowifi.sim.map.LocationTree.Companion.sha256

/**
 * The map server's named tree (map version 3): a 256-level sparse Merkle tree
 * keyed by `SHA-256(len(type) | type | name)`, each leaf holding the hashes of
 * that name's records. Produces the root for the map head and, for any key,
 * the `NamedProof` (bitmap + siblings from the root down) that the client's
 * `NamedProof.rootFor` folds back up. Hashing written independently of the
 * client's.
 */
class NamedTree(leaves: Map<KeyBytes, List<ByteArray>>) {

    /** A 32-byte key with content equality. */
    class KeyBytes(val bytes: ByteArray) {
        init { require(bytes.size == 32) }
        override fun equals(other: Any?) = other is KeyBytes && bytes.contentEquals(other.bytes)
        override fun hashCode() = bytes.contentHashCode()
    }

    private val leaves: Map<KeyBytes, List<ByteArray>> = leaves.filterValues { it.isNotEmpty() }
    private val keys: List<ByteArray> = this.leaves.keys.map { it.bytes }

    fun rootHash(): ByteArray = subtree(keys, 0)

    /** The proof for [key], whether it holds records or not. */
    fun proof(key: ByteArray): Proof {
        val bitmap = ByteArray(DEPTH / 8)
        val siblings = ArrayList<ByteArray>()
        var sameSoFar = keys
        for (d in 0 until DEPTH) {
            val (same, other) = sameSoFar.partition { bit(it, d) == bit(key, d) }
            if (other.isNotEmpty()) {
                bitmap[d / 8] = (bitmap[d / 8].toInt() or (0x80 ushr (d % 8))).toByte()
                siblings += subtree(other, d + 1)
            }
            sameSoFar = same
        }
        return Proof(bitmap, siblings)
    }

    class Proof(val bitmap: ByteArray, val siblings: List<ByteArray>)

    /** Hash of the subtree at [depth] that holds exactly [subset] (all sharing its path). */
    private fun subtree(subset: List<ByteArray>, depth: Int): ByteArray = when {
        subset.isEmpty() -> EMPTY[depth]
        depth == DEPTH -> leafHash(subset.single())
        subset.size == 1 -> {
            val key = subset.single()
            var h = leafHash(key)
            for (d in DEPTH - 1 downTo depth) {
                h = if (bit(key, d) == 0) inner(h, EMPTY[d + 1]) else inner(EMPTY[d + 1], h)
            }
            h
        }
        else -> {
            val (left, right) = subset.partition { bit(it, depth) == 0 }
            inner(subtree(left, depth + 1), subtree(right, depth + 1))
        }
    }

    private fun leafHash(key: ByteArray): ByteArray = leafHash(key, leaves.getValue(KeyBytes(key)))

    companion object {
        const val DEPTH = 256

        fun inner(left: ByteArray, right: ByteArray): ByteArray = sha256(byteArrayOf(0x11), left, right)

        fun leafHash(key: ByteArray, recordHashes: List<ByteArray>): ByteArray =
            sha256(byteArrayOf(0x10), key, *recordHashes.sortedWith(UNSIGNED).toTypedArray())

        /** `EMPTY[d]`: hash of an empty subtree rooted at depth d. */
        val EMPTY: List<ByteArray> = run {
            val h = arrayOfNulls<ByteArray>(DEPTH + 1)
            h[DEPTH] = sha256(byteArrayOf(0x12))
            for (d in DEPTH - 1 downTo 0) h[d] = inner(h[d + 1]!!, h[d + 1]!!)
            h.map { it!! }
        }

        fun bit(key: ByteArray, d: Int) = (key[d / 8].toInt() shr (7 - d % 8)) and 1

        /** The key of ([type], [name]). */
        fun key(type: String, name: String): ByteArray {
            val t = type.toByteArray(Charsets.UTF_8)
            return sha256(byteArrayOf(t.size.toByte()), t, name.toByteArray(Charsets.UTF_8))
        }
    }
}
