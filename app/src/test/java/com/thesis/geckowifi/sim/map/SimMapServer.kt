package com.thesis.geckowifi.sim.map

import com.thesis.geckowifi.data.remote.GeckoClient
import com.thesis.geckowifi.data.remote.MapServer
import com.thesis.geckowifi.enterprise.RealmRecordClient
import com.thesis.geckowifi.geopki.bitstring.RawBitStringPair
import com.thesis.geckowifi.geopki.bitstring.RawXYBitString
import com.thesis.geckowifi.geopki.crypto.MAP_HEAD_VERSION
import com.thesis.geckowifi.geopki.crypto.MapHead
import com.thesis.geckowifi.geopki.crypto.NamedRecord
import com.thesis.geckowifi.geopki.crypto.SignedConsistencyHead
import com.thesis.geckowifi.geopki.crypto.SignedMapHead
import com.thesis.geckowifi.geopki.crypto.bytesToHash
import com.thesis.geckowifi.geopki.crypto.certificateTypes
import com.thesis.geckowifi.network.Route
import com.thesis.geckowifi.sim.clock.MutableClock
import com.thesis.geckowifi.sim.map.LocationTree.Companion.sha256
import com.thesis.geckowifi.sim.map.NamedTree.KeyBytes
import com.thesis.geckowifi.sim.net.Endpoint
import com.thesis.geckowifi.sim.pki.TestPki
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.mockwebserver.SocketPolicy
import okio.Buffer
import okio.ByteString.Companion.toByteString
import java.io.Closeable
import java.security.KeyPair
import java.security.Signature
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import geopki.NamedProof as ProtoNamedProof
import geopki.NamedResponse as ProtoNamedResponse
import geopki.Request as ProtoRequest
import geopki.Response as ProtoResponse
import geopki.SignedConsistencyHead as ProtoSignedConsistencyHead
import geopki.trillian.Proof as ProtoTrillianProof

/**
 * A GECKO map server in the test process: the three endpoints the app uses,
 * answered with real, verifiable proofs signed by a test key.
 *
 * - `POST /v1/query[?c]`: location tree nodes for the queried cells, the
 *   bodies of the requested types, map head, consistency head, inclusion proof.
 * - `GET /v1/get-smh`: the current signed map head.
 * - `GET /v1/named/<type>/<name>`: the name's records and their proof.
 *
 * Tests change the map ([register], [revoke], [putRecord], [removeRecord]) and
 * [release] it: a release rebuilds both trees, signs a map head at the
 * simulated [clock]'s time and appends it to the consistency log. With
 * [autoRelease] (default), a request after a change releases first.
 * [behaviour] makes it fail or attack (see [MapBehaviour]).
 */
class SimMapServer(
    private val clock: MutableClock,
    val key: KeyPair = TestPki.ecKeyPair(),
    private val maxXyDepth: Int = 40,
    var autoRelease: Boolean = true,
    /** The endpoint's name in recorded traffic. */
    name: String = "map server"
) : Closeable {

    /** The endpoints of the map server's API. */
    enum class Api { QUERY, MAP_HEAD, NAMED, OTHER }

    /** One request the server answered. */
    data class Served(val endpoint: Api, val path: String, val behaviour: MapBehaviour, val release: Int?)

    /** A published state of the map. */
    class Release(
        val index: Int,
        val tree: LocationTree,
        val named: NamedTree,
        val head: MapHead,
        val signature: ByteArray,
        val certificates: Map<String, ByteArray>,
        val records: Map<KeyBytes, List<ByteArray>>
    ) {
        val signedMapHead: SignedMapHead get() = SignedMapHead(head, signature)
    }

    private val web = MockWebServer()
    private val attackerKey: KeyPair by lazy { TestPki.ecKeyPair() }

    // The map as tests edit it.
    private val certificates = LinkedHashMap<String, ByteArray>()
    private val records = LinkedHashMap<KeyBytes, MutableList<ByteArray>>()
    private var dirty = false

    private val log = ConsistencyLog()
    private val _releases = ArrayList<Release>()
    val releases: List<Release> get() = synchronized(this) { _releases.toList() }

    /** What the server does, for every endpoint without an entry in [behaviourFor]. */
    @Volatile var behaviour: MapBehaviour = MapBehaviour.Honest
    val behaviourFor: MutableMap<Api, MapBehaviour> = java.util.concurrent.ConcurrentHashMap()

    val served: MutableList<Served> = CopyOnWriteArrayList()

    init {
        web.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = handle(request)
        }
    }

    fun start(): SimMapServer = apply { web.start() }

    val baseUrl: String get() = web.url("/").toString().removeSuffix("/")

    /** This server for the [com.thesis.geckowifi.sim.net.VirtualNetwork]. */
    val endpoint: Endpoint = Endpoint(name) { web.port }

    /**
     * The app's view of this server: reached directly at [baseUrl], or by name
     * through a virtual network (e.g. `http://map.gecko.test:1234`), with
     * [defaultRoute] for the clients the app doesn't bind to a network.
     */
    fun mapServer(defaultRoute: Route? = null, baseUrl: String = this.baseUrl): MapServer =
        MapServer(baseUrl, { key.public }, defaultRoute)

    override fun close() = web.shutdown()

    // ---- the map ----

    /** Adds [certificate] (its exact bytes are what the tree hashes). */
    fun register(certificate: ByteArray) = synchronized(this) {
        certificates[idOf(certificate)] = certificate
        dirty = true
    }

    fun revoke(certificate: ByteArray) = synchronized(this) {
        certificates.remove(idOf(certificate))
        dirty = true
    }

    /** Adds a named record under its own type and name. */
    fun putRecord(record: ByteArray) = synchronized(this) {
        val parsed = NamedRecord.parse(record)
        records.getOrPut(KeyBytes(NamedTree.key(parsed.type, parsed.name))) { ArrayList() } += record
        dirty = true
    }

    fun removeRecord(record: ByteArray) = synchronized(this) {
        val parsed = NamedRecord.parse(record)
        records[KeyBytes(NamedTree.key(parsed.type, parsed.name))]?.removeIf { it.contentEquals(record) }
        dirty = true
    }

    /** Publishes the map as it is now; returns the release's index. */
    fun release(): Int = synchronized(this) {
        val index = _releases.size
        val tree = buildTree(certificates.values) { certificateTypes(it) }
        val named = NamedTree(records.mapValues { (_, r) -> r.map { sha256(it) } })
        val head = MapHead(MAP_HEAD_VERSION, bytesToHash(tree.rootHash()), clock.nanos(), emptyList(), bytesToHash(named.rootHash()))
        val release = Release(index, tree, named, head, sign(key, head.tbsBytes()), certificates.toMap(),
            records.mapValues { it.value.toList() })
        val logIndex = log.append(release.signedMapHead.toProtoBytes())
        check(logIndex == index)
        _releases += release
        dirty = false
        index
    }

    /** The latest release; releases the current map first if needed. */
    fun current(): Release = synchronized(this) {
        if (_releases.isEmpty() || (autoRelease && dirty)) release()
        _releases.last()
    }

    // ---- answers ----

    private fun handle(request: RecordedRequest): MockResponse {
        val path = request.requestUrl?.encodedPath.orEmpty()
        val endpoint = when {
            request.method == "POST" && path == "/v1/query" -> Api.QUERY
            request.method == "GET" && path == "/v1/get-smh" -> Api.MAP_HEAD
            request.method == "GET" && path.startsWith("/v1/named/") -> Api.NAMED
            else -> Api.OTHER
        }
        val behaviour = behaviourFor[endpoint] ?: behaviour
        if (endpoint == Api.OTHER) {
            served += Served(endpoint, request.path.orEmpty(), behaviour, null)
            return MockResponse().setResponseCode(404)
        }
        val release = current().let { latest ->
            if (behaviour is MapBehaviour.Replay) releases[behaviour.release] else latest
        }
        served += Served(endpoint, request.path.orEmpty(), behaviour, release.index)

        when (behaviour) {
            MapBehaviour.Unreachable -> return MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST)
            is MapBehaviour.Http -> return MockResponse().setResponseCode(behaviour.code)
            MapBehaviour.Malformed -> return MockResponse().setBody(Buffer().write(ByteArray(16) { 0xFF.toByte() }))
            MapBehaviour.Oversized -> {
                val limit = when (endpoint) {
                    Api.QUERY -> GeckoClient.MAX_ANSWER_BYTES
                    Api.MAP_HEAD -> GeckoClient.MAX_MAP_HEAD_BYTES
                    else -> RealmRecordClient.MAX_ANSWER_BYTES
                }
                return MockResponse().setBody(Buffer().write(ByteArray((limit + 1).toInt())))
            }
            else -> Unit
        }

        val body = when (endpoint) {
            Api.QUERY -> ProtoResponse.ADAPTER.encode(queryAnswer(request, release, behaviour))
            Api.MAP_HEAD -> mapHead(release, behaviour).toProtoBytes()
            Api.NAMED -> ProtoNamedResponse.ADAPTER.encode(namedAnswer(path, release, behaviour))
            Api.OTHER -> error("unreachable")
        }
        val response = MockResponse().setBody(Buffer().write(body))
        if (behaviour is MapBehaviour.Slow) response.setHeadersDelay(behaviour.millis, TimeUnit.MILLISECONDS)
        return response
    }

    private fun queryAnswer(request: RecordedRequest, release: Release, behaviour: MapBehaviour): ProtoResponse {
        val query = ProtoRequest.ADAPTER.decode(request.body.readByteArray())
        val withCertificates = request.requestUrl?.queryParameterNames?.contains("c") == true
        val cells = query.XYBitStrings.map { RawXYBitString(it.geopki_XYBitString.toULong(), it.XYBitStringLen) }

        // A relabelling server builds and signs its own tree.
        val (tree, head) = if (behaviour == MapBehaviour.RelabelTypes) {
            val forged = buildTree(release.certificates.values) { certificateTypes(it) + "relabelled" }
            forged to release.head.copy(rootHash = bytesToHash(forged.rootHash()))
        } else {
            release.tree to release.head
        }

        val answer = tree.answer(cells, query.MinAltitude, query.MaxAltitude)
        val wanted = query.Types.toSet()
        val requiredHashes = answer.pairs.flatMap { tree.entriesAt(it) }.map { parseEntry(it) }
            .filter { (type, _) -> wanted.isEmpty() || type in wanted }
            .map { it.second }.toSet()

        var pairs = answer.pairs
        val extraEntries = HashMap<RawBitStringPair, List<ByteArray>>()
        var bodies = if (withCertificates) release.certificates.filterKeys { it in requiredHashes }.values.toList() else emptyList()

        when (behaviour) {
            MapBehaviour.TamperedTree ->
                extraEntries[pairs.first()] = listOf(LocationTree.entry("wifi", "not in the signed tree".toByteArray()))
            is MapBehaviour.WithholdCertificate ->
                bodies = bodies.filterNot { behaviour.certificateId == null || certificateIdOf(it) == behaviour.certificateId }
            is MapBehaviour.ExtraCertificate -> bodies = bodies + behaviour.certificate
            MapBehaviour.HideNode -> {
                val victim = pairs.drop(1).lastOrNull { tree.entriesAt(it).isNotEmpty() } ?: pairs.drop(1).lastOrNull()
                    ?: error("HideNode: the answer has only the root node")
                pairs = answer.withHidden(victim)
            }
            else -> Unit
        }

        var nodes = answer.toProto(pairs, extraEntries)
        if (behaviour == MapBehaviour.DuplicateNode) nodes = nodes + nodes.last()

        return ProtoResponse(
            geopki_SignedConsistencyHead = consistencyHead(behaviour),
            geopki_SignedMapHead = signHead(head, behaviour, release).toProto(),
            InclusionProof = inclusionProof(release),
            Nodes = nodes,
            Certificates = bodies.map { it.toByteString() }
        )
    }

    private fun namedAnswer(path: String, release: Release, behaviour: MapBehaviour): ProtoNamedResponse {
        val (type, name) = path.removePrefix("/v1/named/").split('/', limit = 2).let { it[0] to it.getOrElse(1) { "" } }
        val key = NamedTree.key(type, java.net.URLDecoder.decode(name, "UTF-8"))
        var records = release.records[KeyBytes(key)].orEmpty()
        when (behaviour) {
            MapBehaviour.NamedWrongRecord -> records = records +
                (release.records.entries.firstOrNull { !it.key.bytes.contentEquals(key) }?.value?.first()
                    ?: error("NamedWrongRecord: the map has no records of another name"))
            MapBehaviour.NamedDropRecord -> records = records.drop(1)
            MapBehaviour.NamedFakeAbsence -> records = emptyList()
            else -> Unit
        }
        val proof = release.named.proof(key)
        return ProtoNamedResponse(
            geopki_SignedConsistencyHead = consistencyHead(behaviour),
            geopki_SignedMapHead = mapHead(release, behaviour).toProto(),
            InclusionProof = inclusionProof(release),
            Records = records.map { it.toByteString() },
            Proof = ProtoNamedProof(Bitmap = proof.bitmap.toByteString(), Siblings = proof.siblings.map { it.toByteString() })
        )
    }

    private fun mapHead(release: Release, behaviour: MapBehaviour): SignedMapHead = signHead(release.head, behaviour, release)

    /** The release's own signature when nothing changed, else a fresh one by whoever signs in [behaviour]. */
    private fun signHead(head: MapHead, behaviour: MapBehaviour, release: Release): SignedMapHead = when (behaviour) {
        MapBehaviour.WrongKey -> SignedMapHead(head, sign(attackerKey, head.tbsBytes()))
        MapBehaviour.WrongVersion -> head.copy(version = 2, namedRootHash = null).let { SignedMapHead(it, sign(key, it.tbsBytes())) }
        else -> if (head == release.head) release.signedMapHead else SignedMapHead(head, sign(key, head.tbsBytes()))
    }

    /** The log's current head, covering every release so far. */
    private fun consistencyHead(behaviour: MapBehaviour): ProtoSignedConsistencyHead = synchronized(this) {
        val unsigned = SignedConsistencyHead(bytesToHash(log.root()), _releases.last().head.timestamp, log.size.toLong(), ByteArray(0))
        val signer = if (behaviour == MapBehaviour.WrongKey || behaviour == MapBehaviour.BrokenConsistency) attackerKey else key
        val signature = sign(signer, unsigned.tbsBytes())
        ProtoSignedConsistencyHead(
            RootHash = unsigned.rootHash.bytes.toByteString(), Timestamp = unsigned.timestamp, Size = unsigned.size,
            Signature = signature.toByteString()
        )
    }

    private fun inclusionProof(release: Release) = synchronized(this) {
        ProtoTrillianProof.ADAPTER.encode(
            ProtoTrillianProof(leaf_index = release.index.toLong(), hashes = log.inclusionProof(release.index).map { it.toByteString() })
        ).toByteString()
    }

    private fun buildTree(certificates: Collection<ByteArray>, types: (ByteArray) -> Set<String>): LocationTree {
        val cells = HashMap<RawBitStringPair, MutableList<ByteArray>>()
        for (certificate in certificates) {
            val entries = types(certificate).map { LocationTree.entry(it, certificate) }
            for (cell in CellCover.cells(certificate, maxXyDepth)) cells.getOrPut(cell) { ArrayList() } += entries
        }
        return LocationTree(cells)
    }

    companion object {
        fun sign(key: KeyPair, data: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
            initSign(key.private)
            update(data)
            sign()
        }

        /** The id the server uses for a certificate: its hash, as the client prints it. */
        fun idOf(certificate: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(sha256(certificate))

        fun certificateIdOf(certificate: ByteArray): String? = runCatching {
            Json.parseToJsonElement(String(certificate, Charsets.UTF_8)).jsonObject["certificate_id"]?.jsonPrimitive?.content
        }.getOrNull()

        /** (type, certificate hash as [idOf]) of an entry. */
        private fun parseEntry(entry: ByteArray): Pair<String, String> {
            val n = entry[0].toInt() and 0xFF
            return String(entry, 1, n, Charsets.UTF_8) to
                Base64.getUrlEncoder().withoutPadding().encodeToString(entry.copyOfRange(1 + n, entry.size))
        }
    }
}
