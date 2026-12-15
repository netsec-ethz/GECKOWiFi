package com.thesis.geckowifi.sim.map

import com.thesis.geckowifi.geopki.bitstring.C_Z
import com.thesis.geckowifi.geopki.bitstring.D
import com.thesis.geckowifi.geopki.bitstring.RawBitStringPair
import com.thesis.geckowifi.geopki.bitstring.RawXYBitString
import com.thesis.geckowifi.geopki.bitstring.RawZBitString
import com.thesis.geckowifi.geopki.bitstring.X_BITS
import com.thesis.geckowifi.geopki.bitstring.Y_BITS
import com.thesis.geckowifi.geopki.bitstring.Z_BITS
import com.thesis.geckowifi.geopki.bitstring.bitString
import com.thesis.geckowifi.geopki.bitstring.leftChild
import com.thesis.geckowifi.geopki.bitstring.rightChild
import com.thesis.geckowifi.geopki.bitstring.undiscretizeX
import com.thesis.geckowifi.geopki.bitstring.undiscretizeY
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.double
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Where the fake map server stores a certificate: the cells that cover its
 * areas. This is the fake's own placement, not geopki's (the client never
 * checks placement, only that the tree is consistent and complete):
 *
 * - xy: a quadtree-style cover of each exterior ring, down to [maxXyDepth]
 *   bits (40 ≈ 20–30 m cells in Zurich). Cells cut by the boundary are kept,
 *   so the cover is a superset of the area; holes are ignored (also a superset).
 * - z: the exact cover of the area's altitude range by z cells, or the whole
 *   z range (z root) without `areas_altitude`.
 *
 * A superset is safe: the map may list a certificate near its area, and the
 * app decides with `coversLocation` whether it applies.
 */
object CellCover {

    fun cells(certificate: ByteArray, maxXyDepth: Int = 40): Set<RawBitStringPair> {
        val json = Json.parseToJsonElement(String(certificate, Charsets.UTF_8)).jsonObject
        val areas = (json["areas"] as? JsonArray).orEmpty()
        val altitudes = (json["areas_altitude"] as? JsonArray).orEmpty()
        val out = LinkedHashSet<RawBitStringPair>()
        areas.forEachIndexed { i, area ->
            val rings = area.jsonObject["coordinates"]?.jsonArray?.getOrNull(0)?.jsonArray.orEmpty()
            val z = (altitudes.getOrNull(i) as? JsonArray)
                ?.let { zCells(it[0].jsonPrimitive.double, it[1].jsonPrimitive.double) }
                ?: listOf(RawZBitString(0u, 0))
            for (ring in rings) {
                val polygon = ring.jsonArray.map { p -> p.jsonArray.let { it[0].jsonPrimitive.double to it[1].jsonPrimitive.double } }
                for (xy in xyCells(polygon, maxXyDepth)) for (zc in z) out += RawBitStringPair(xy, zc)
            }
        }
        return out
    }

    /** Cells covering [polygon] (lng, lat), from the root down to at most [maxDepth] bits. */
    fun xyCells(polygon: List<Pair<Double, Double>>, maxDepth: Int): List<RawXYBitString> {
        val box = Box(polygon.minOf { it.first }, polygon.minOf { it.second }, polygon.maxOf { it.first }, polygon.maxOf { it.second })
        val out = ArrayList<RawXYBitString>()
        fun visit(cell: RawXYBitString) {
            val b = boxOf(cell)
            if (!b.meets(box)) return
            val corners = listOf(b.w to b.s, b.w to b.n, b.e to b.s, b.e to b.n)
            val whollyInside = corners.all { inside(it, polygon) } && polygon.none { b.strictlyContains(it) }
            if (cell.xyBitStringLen >= maxDepth || whollyInside) {
                out += cell
                return
            }
            visit(cell.leftChild())
            visit(cell.rightChild())
        }
        visit(RawXYBitString(0uL, 0))
        return out
    }

    /** The z cells exactly covering altitudes [minMeters, maxMeters]. */
    fun zCells(minMeters: Double, maxMeters: Double): List<RawZBitString> {
        val lo = (minMeters.toInt() - D).coerceIn(0, C_Z.toInt())
        val hi = (maxMeters.toInt() - D).coerceIn(0, C_Z.toInt())
        val out = ArrayList<RawZBitString>()
        fun visit(cell: RawZBitString) {
            val z = cell.bitString()
            val first = z.zMin.toInt()
            val last = first + (1 shl (Z_BITS - z.zPrecision)) - 1
            if (last < lo || first > hi) return
            if (first >= lo && last <= hi) {
                out += cell
                return
            }
            visit(cell.leftChild())
            visit(cell.rightChild())
        }
        visit(RawZBitString(0u, 0))
        return out
    }

    private data class Box(val w: Double, val s: Double, val e: Double, val n: Double) {
        fun meets(o: Box) = w <= o.e && e >= o.w && s <= o.n && n >= o.s
        fun strictlyContains(p: Pair<Double, Double>) = p.first > w && p.first < e && p.second > s && p.second < n
    }

    private fun boxOf(cell: RawXYBitString): Box {
        val bs = cell.bitString()
        val xSpan = 1uL shl (X_BITS - bs.xPrecision)
        val ySpan = 1uL shl (Y_BITS - bs.yPrecision)
        return Box(
            w = undiscretizeX(bs.xMin), s = undiscretizeY(bs.yMin),
            e = undiscretizeX((bs.xMin.toULong() + xSpan).toUInt()),
            n = undiscretizeY((bs.yMin.toULong() + ySpan).toUInt())
        )
    }

    /** Ray casting; points on the boundary may go either way (the cover keeps boundary cells anyway). */
    private fun inside(p: Pair<Double, Double>, polygon: List<Pair<Double, Double>>): Boolean {
        var inside = false
        var j = polygon.size - 1
        for (i in polygon.indices) {
            val (xi, yi) = polygon[i]
            val (xj, yj) = polygon[j]
            if ((yi > p.second) != (yj > p.second) && p.first < (xj - xi) * (p.second - yi) / (yj - yi) + xi) inside = !inside
            j = i
        }
        return inside
    }

    private fun JsonArray?.orEmpty(): List<kotlinx.serialization.json.JsonElement> = this ?: emptyList()
}
