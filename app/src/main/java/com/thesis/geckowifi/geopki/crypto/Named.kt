package com.thesis.geckowifi.geopki.crypto

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.intOrNull
import java.security.MessageDigest
import java.security.PublicKey
import java.time.Instant
import java.time.format.DateTimeParseException
import geopki.NamedResponse as ProtoNamedResponse
import geopki.Response as ProtoResponse

/*
 * Kotlin port of netsec-ethz/geopki `pkg/crypto/named_tree.go`,
 * `named_record.go` and `named_verification.go` (map version 3): the named
 * tree holds records looked up by (type, name) instead of by location, e.g.
 * the RADIUS servers of an eduroam realm (type "realm", name "ethz.ch").
 * The client only verifies; it never builds a tree.
 */

const val NAMED_TREE_DEPTH = 256

private const val NAMED_LEAF_PREFIX: Byte = 0x10
private const val NAMED_INNER_PREFIX: Byte = 0x11
private const val NAMED_EMPTY_PREFIX: Byte = 0x12

private fun sha256(vararg parts: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-256").run {
        parts.forEach { update(it) }
        digest()
    }

private fun namedInnerHash(left: ByteArray, right: ByteArray): ByteArray =
    sha256(byteArrayOf(NAMED_INNER_PREFIX), left, right)

/** `NAMED_EMPTY_HASHES[d]`: the hash of an empty subtree whose root is at depth d. */
internal val NAMED_EMPTY_HASHES: List<ByteArray> by lazy {
    val hashes = arrayOfNulls<ByteArray>(NAMED_TREE_DEPTH + 1)
    hashes[NAMED_TREE_DEPTH] = sha256(byteArrayOf(NAMED_EMPTY_PREFIX))
    for (d in NAMED_TREE_DEPTH - 1 downTo 0) hashes[d] = namedInnerHash(hashes[d + 1]!!, hashes[d + 1]!!)
    hashes.map { it!! }
}

/** The position of the records of ([type], [name]) in the named tree; the type is length-prefixed. */
fun namedKey(type: String, name: String): ByteArray {
    val typeBytes = type.toByteArray(Charsets.UTF_8)
    require(typeBytes.size in 1..255) { "type must have 1 to 255 bytes" }
    return sha256(byteArrayOf(typeBytes.size.toByte()), typeBytes, name.toByteArray(Charsets.UTF_8))
}

/** The hash of the leaf at [key] holding the records with [recordHashes] (at least one, any order). */
fun namedLeafHash(key: ByteArray, recordHashes: List<ByteArray>): ByteArray =
    sha256(byteArrayOf(NAMED_LEAF_PREFIX), key, *recordHashes.sortedWith(UNSIGNED_BYTE_ARRAY_COMPARATOR).toTypedArray())

/** Bit d of [key], most significant first. */
private fun keyBit(key: ByteArray, d: Int): Int = (key[d / 8].toInt() shr (7 - d % 8)) and 1

/**
 * The path from the named tree's root to a key: bit d of [bitmap] (most
 * significant first) is set if the sibling at depth d+1 isn't empty, and
 * [siblings] holds those, from the root down. The same proof shows what a
 * key holds and that it holds nothing.
 */
class NamedProof(val bitmap: ByteArray, val siblings: List<ByteArray>) {

    /**
     * The root this proof leads to for [key] holding the records with
     * [recordHashes]; none means the key is empty (proof of absence). The
     * proof is valid if the result equals the signed named root.
     */
    fun rootFor(key: ByteArray, recordHashes: List<ByteArray>): ByteArray {
        if (bitmap.size != NAMED_TREE_DEPTH / 8) {
            throw GeoPkiVerificationException("proof bitmap has ${bitmap.size} bytes, expected ${NAMED_TREE_DEPTH / 8}")
        }
        siblings.forEachIndexed { i, s ->
            if (s.size != SHA256Hash.SIZE_BYTES) throw GeoPkiVerificationException("sibling $i has ${s.size} bytes")
        }
        val setBits = bitmap.sumOf { Integer.bitCount(it.toInt() and 0xFF) }
        if (setBits != siblings.size) {
            throw GeoPkiVerificationException("the proof's bitmap marks $setBits siblings, but it lists ${siblings.size}")
        }
        val sorted = recordHashes.sortedWith(UNSIGNED_BYTE_ARRAY_COMPARATOR)
        for (i in 1 until sorted.size) {
            if (sorted[i].contentEquals(sorted[i - 1])) throw GeoPkiVerificationException("a record appears twice")
        }

        var h = if (sorted.isEmpty()) NAMED_EMPTY_HASHES[NAMED_TREE_DEPTH] else namedLeafHash(key, sorted)
        var next = siblings.size - 1
        for (d in NAMED_TREE_DEPTH - 1 downTo 0) {
            val sibling = if (keyBit(bitmap, d) == 1) siblings[next--] else NAMED_EMPTY_HASHES[d + 1]
            h = if (keyBit(key, d) == 0) namedInnerHash(h, sibling) else namedInnerHash(sibling, h)
        }
        return h
    }
}

/**
 * A record of the named tree (geopki `crypto.NamedRecord`): a statement about
 * [name] of some [type], signed by a registration [authority]. [payload] is in
 * the type's format; [marshaled] are the bytes as stored, which the tree hashes.
 */
class NamedRecord private constructor(
    val version: Int,
    val type: String,
    val name: String,
    val authority: String,
    val notValidBefore: Instant?,
    val notValidAfter: Instant,
    val payload: JsonElement,
    val marshaled: ByteArray
) {
    val hash: ByteArray get() = sha256(marshaled)

    fun isValidAt(t: Instant): Boolean =
        (notValidBefore == null || !t.isBefore(notValidBefore)) && !t.isAfter(notValidAfter)

    companion object {
        const val VERSION = 1
        private val FIELDS = setOf("version", "type", "name", "authority", "not_valid_before", "not_valid_after", "payload", "signature")

        /**
         * Parses a record. Unknown fields are rejected, like the server does,
         * so a field this client would ignore can't change what it reads.
         */
        fun parse(raw: ByteArray): NamedRecord {
            val obj = runCatching { Json.parseToJsonElement(String(raw, Charsets.UTF_8)) as JsonObject }.getOrNull()
                ?: throw GeoPkiVerificationException("record is not a JSON object")
            obj.keys.firstOrNull { it !in FIELDS }?.let { throw GeoPkiVerificationException("record has unknown field \"$it\"") }
            fun str(key: String): String? = (obj[key] as? JsonPrimitive)?.takeIf { it.isString }?.content
            fun time(key: String): Instant? = str(key)?.takeIf { it.isNotEmpty() }?.let {
                try { Instant.parse(it) } catch (e: DateTimeParseException) { throw GeoPkiVerificationException("record's $key is not RFC 3339") }
            }
            val version = (obj["version"] as? JsonPrimitive)?.intOrNull
            if (version != VERSION) throw GeoPkiVerificationException("unsupported record version $version")
            val type = str("type")?.takeIf { it.isNotEmpty() } ?: throw GeoPkiVerificationException("record has no type")
            val name = str("name")?.takeIf { it.isNotEmpty() } ?: throw GeoPkiVerificationException("record has no name")
            val authority = str("authority")?.takeIf { it.isNotEmpty() } ?: throw GeoPkiVerificationException("record has no authority")
            val notValidAfter = time("not_valid_after") ?: throw GeoPkiVerificationException("record has no not_valid_after")
            val payload = obj["payload"] ?: throw GeoPkiVerificationException("record has no payload")
            return NamedRecord(version, type, name, authority, time("not_valid_before"), notValidAfter, payload, raw.copyOf())
        }
    }
}

/** What [verifyNamedResponse] established: the records under (type, name), and the map head that proves them. */
class VerifiedNamedAnswer(val records: List<NamedRecord>, val mapHead: SignedMapHead)

/**
 * Verifies an answer to `GET /v1/named/<type>/<name>` (geopki
 * `VerifyNamedResponse`): the map head is signed by the map server and of
 * [MAP_HEAD_VERSION], and the proof shows that the records returned are
 * exactly those the map holds under ([type], [name]). No records means the
 * map holds none. Doesn't check the records' validity periods or their
 * authorities' signatures: the map server checked those when it accepted
 * them. Doesn't check consistency; see [ensureNamedConsistency].
 */
fun verifyNamedResponse(response: ProtoNamedResponse, type: String, name: String, publicKey: PublicKey): VerifiedNamedAnswer {
    val protoSmh = response.geopki_SignedMapHead ?: throw GeoPkiVerificationException("response does not contain a SMH")
    val smh = SignedMapHead.fromProto(protoSmh)
    if (smh.mapHead.version != MAP_HEAD_VERSION) {
        throw GeoPkiVerificationException("the SMH has map version ${smh.mapHead.version}, expected $MAP_HEAD_VERSION")
    }
    if (!smh.verify(publicKey)) throw GeoPkiVerificationException("signature on the SMH is invalid")

    val protoProof = response.Proof ?: throw GeoPkiVerificationException("proof is missing")
    val proof = NamedProof(protoProof.Bitmap.toByteArray(), protoProof.Siblings.map { it.toByteArray() })

    val records = response.Records.mapIndexed { i, raw ->
        val record = try {
            NamedRecord.parse(raw.toByteArray())
        } catch (e: GeoPkiVerificationException) {
            throw GeoPkiVerificationException("record $i: ${e.message}")
        }
        if (record.type != type || record.name != name) {
            throw GeoPkiVerificationException("record $i is for (\"${record.type}\", \"${record.name}\"), not (\"$type\", \"$name\")")
        }
        record
    }

    val root = proof.rootFor(namedKey(type, name), records.map { it.hash })
    if (!root.contentEquals(smh.mapHead.namedRootHash?.bytes)) {
        throw GeoPkiVerificationException(
            if (records.isEmpty()) "the proof of absence doesn't match the signed named root"
            else "the records and proof don't match the signed named root"
        )
    }
    return VerifiedNamedAnswer(records, smh)
}

/** Checks that a named answer's map head is in the consistency log, like [ensureConsistency]. */
fun ensureNamedConsistency(response: ProtoNamedResponse, publicKey: PublicKey) =
    ensureConsistency(
        ProtoResponse(
            geopki_SignedConsistencyHead = response.geopki_SignedConsistencyHead,
            geopki_SignedMapHead = response.geopki_SignedMapHead,
            InclusionProof = response.InclusionProof
        ),
        publicKey
    )
