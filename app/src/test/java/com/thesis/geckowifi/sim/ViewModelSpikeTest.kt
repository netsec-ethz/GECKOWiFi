package com.thesis.geckowifi.sim

import com.thesis.geckowifi.data.local.InMemoryHistoryStore
import com.thesis.geckowifi.data.local.InMemoryRegistrationCache
import com.thesis.geckowifi.data.local.InMemoryTrustPreferenceStore
import com.thesis.geckowifi.data.local.InMemoryVerdictStore
import com.thesis.geckowifi.data.remote.MapServer
import com.thesis.geckowifi.geopki.bitstring.ROOT_NODE
import com.thesis.geckowifi.geopki.crypto.MAP_HEAD_VERSION
import com.thesis.geckowifi.geopki.crypto.MapHead
import com.thesis.geckowifi.geopki.crypto.NAMED_EMPTY_HASHES
import com.thesis.geckowifi.geopki.crypto.Node
import com.thesis.geckowifi.geopki.crypto.SignedConsistencyHead
import com.thesis.geckowifi.geopki.crypto.SignedMapHead
import com.thesis.geckowifi.geopki.crypto.bytesToHash
import com.thesis.geckowifi.geopki.crypto.leafHash
import com.thesis.geckowifi.location.LocationFix
import com.thesis.geckowifi.location.LocationSource
import com.thesis.geckowifi.network.Route
import com.thesis.geckowifi.network.ScannedNetwork
import com.thesis.geckowifi.network.WifiEnvironment
import com.thesis.geckowifi.sim.clock.MutableClock
import com.thesis.geckowifi.sim.pki.TestPki
import com.thesis.geckowifi.ui.VerificationViewModel
import com.thesis.geckowifi.verification.CertProbe
import com.thesis.geckowifi.verification.DecisionCache
import com.thesis.geckowifi.verification.GeoQueryEncoder
import com.thesis.geckowifi.verification.LookupStatus
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.ExecutorCoroutineDispatcher
import kotlinx.coroutines.newSingleThreadContext
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okio.Buffer
import okio.ByteString.Companion.toByteString
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.security.KeyPair
import java.security.Signature
import java.time.Duration
import geopki.Node as ProtoNode
import geopki.Response as ProtoResponse
import geopki.SignedConsistencyHead as ProtoSignedConsistencyHead
import geopki.trillian.Proof as ProtoTrillianProof

/**
 * Step 2 of hermetic-notes: proves the riskiest assumption of the harness
 * before building it. The real [VerificationViewModel] runs on the JVM
 * (Compose state, viewModelScope on a "main" thread), with the real engine,
 * GeckoClient and proof verification, against a map server in the test
 * process. Only WiFi and location are stubs here; the simulated world
 * replaces them later.
 */
@OptIn(ExperimentalCoroutinesApi::class, DelicateCoroutinesApi::class)
class ViewModelSpikeTest {

    private lateinit var main: ExecutorCoroutineDispatcher
    private val server = MockWebServer()
    private val clock = MutableClock()
    private val mapKey = TestPki.ecKeyPair()

    /** What the map server does with the next requests. */
    @Volatile private var behaviour: (RecordedRequest) -> MockResponse = { MockResponse().setResponseCode(503) }

    @Before
    fun setUp() {
        main = newSingleThreadContext("sim-main")
        Dispatchers.setMain(main)
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest) = behaviour(request)
        }
        server.start()
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        main.close()
        server.shutdown()
    }

    @Test
    fun `an unreachable map server is Unreachable, not nothing registered`() = runBlocking {
        val vm = newViewModel()
        onMain { vm.onPermissionResult(true) }
        awaitIdle(vm)

        assertEquals(LookupStatus.UNREACHABLE, vm.certLookup)
        assertTrue(vm.registeredHere.isEmpty())
        assertNull(vm.savedLookup)
        assertEquals(1, server.requestCount)
    }

    @Test
    fun `a verified empty map is OK, saved at the simulated time`() = runBlocking {
        behaviour = { emptyMapAnswer(mapKey) }
        val vm = newViewModel()
        onMain { vm.onPermissionResult(true) }
        awaitIdle(vm)

        assertEquals(LookupStatus.OK, vm.certLookup)
        assertTrue(vm.registeredHere.isEmpty())
        assertNotNull(vm.savedLookup)
        val saved = vm.savedLookup!!
        assertEquals("saved at the simulated clock's time", clock.millis(), saved.fetchedAt)
        assertEquals(clock.millis(), saved.mapHeadMillis)

        val request = server.takeRequest()
        assertEquals("/v1/query?c", request.path)
        assertEquals("POST", request.method)
    }

    @Test
    fun `an answer signed with another key is untrusted`() = runBlocking {
        behaviour = { emptyMapAnswer(TestPki.ecKeyPair()) }
        val vm = newViewModel()
        onMain { vm.onPermissionResult(true) }
        awaitIdle(vm)

        assertEquals(LookupStatus.UNTRUSTED, vm.certLookup)
        assertNull("a failed proof is never saved", vm.savedLookup)
    }

    @Test
    fun `the saved answer expires on the simulated clock`() = runBlocking {
        behaviour = { emptyMapAnswer(mapKey) }
        val vm = newViewModel()
        onMain { vm.onPermissionResult(true) }
        awaitIdle(vm)
        assertNotNull(vm.savedLookup)

        // Map server gone; 30 minutes later the saved answer still stands in.
        behaviour = { MockResponse().setResponseCode(503) }
        clock.advance(Duration.ofMinutes(30))
        onMain { vm.refresh() }
        awaitIdle(vm)
        assertEquals(LookupStatus.OK, vm.certLookup)
        assertEquals("shown as saved", vm.savedLookup!!.fetchedAt, vm.registrationsSavedAt)

        // Past two hours it is dropped, and the place is unknown again.
        clock.advance(Duration.ofHours(2))
        onMain { vm.refresh() }
        awaitIdle(vm)
        assertNull(vm.savedLookup)
        assertEquals(LookupStatus.UNREACHABLE, vm.certLookup)
    }

    // ---- wiring ----

    private suspend fun newViewModel(): VerificationViewModel = onMain {
        VerificationViewModel(
            networkObserver = NoWifi,
            locationProvider = FixedLocation(LocationFix(47.3769, 8.5417, null, 10f, "sim", clock.millis())),
            certProbe = CertProbe(),
            decisionCache = DecisionCache(clock = clock::millis),
            geoQueryEncoder = GeoQueryEncoder(),
            historyStore = InMemoryHistoryStore(),
            trustPreferences = InMemoryTrustPreferenceStore(),
            verdictStore = InMemoryVerdictStore(),
            registrationCache = InMemoryRegistrationCache(),
            mapServer = MapServer(server.url("/").toString().removeSuffix("/"), { mapKey.public }),
            clock = clock,
            showDemoNetworks = false,
            joinLookupDelaysMs = emptyList()
        )
    }

    private suspend fun <T> onMain(block: () -> T): T = withContext(main) { block() }

    /** Waits (real time) until the ViewModel has finished what it started. */
    private suspend fun awaitIdle(vm: VerificationViewModel, timeoutMs: Long = 10_000) {
        val until = System.currentTimeMillis() + timeoutMs
        // Let the launched coroutine start before testing for idleness.
        onMain { }
        while (onMain { vm.isRefreshing || vm.activeCheck != null }) {
            check(System.currentTimeMillis() < until) { "ViewModel still busy after $timeoutMs ms" }
            Thread.sleep(10)
        }
    }

    /**
     * A valid answer for a map with nothing in it: just the root node, a map
     * head over it (and an empty named tree), and a one-entry consistency log.
     * Signed with [key]. The simulated map server (step 3) generalizes this.
     */
    private fun emptyMapAnswer(key: KeyPair): MockResponse {
        val root = Node(pair = ROOT_NODE)
        val timestamp = clock.nanos()
        val head = MapHead(MAP_HEAD_VERSION, root.hash(), timestamp, emptyList(), bytesToHash(NAMED_EMPTY_HASHES[0]))
        val smh = SignedMapHead(head, sign(key, head.tbsBytes()))
        val log = SignedConsistencyHead(bytesToHash(leafHash(smh.toProtoBytes())), timestamp, 1, ByteArray(0))
        val sch = log.copy(signature = sign(key, log.tbsBytes()))
        val response = ProtoResponse(
            geopki_SignedConsistencyHead = ProtoSignedConsistencyHead(
                RootHash = sch.rootHash.bytes.toByteString(), Timestamp = sch.timestamp, Size = sch.size,
                Signature = sch.signature.toByteString()
            ),
            geopki_SignedMapHead = smh.toProto(),
            InclusionProof = ProtoTrillianProof.ADAPTER.encode(ProtoTrillianProof(leaf_index = 0, hashes = emptyList())).toByteString(),
            Nodes = listOf(ProtoNode(geopki_XYBitString = 0, XYBitStringLen = 0, ZBitString = 0, ZBitStringLen = 0)),
            Certificates = emptyList()
        )
        return MockResponse().setBody(Buffer().write(ProtoResponse.ADAPTER.encode(response)))
    }

    private fun sign(key: KeyPair, data: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(key.private)
        update(data)
        sign()
    }

    private object NoWifi : WifiEnvironment {
        override val joinedNetwork: Route? = null
        override val deviceWifiNetwork: Route? = null
        override fun scanResults(): List<ScannedNetwork.Real> = emptyList()
        override fun requestScan(onResults: () -> Unit) = onResults()
        override suspend fun join(ssid: String, bssid: String?, timeoutMs: Int): Route? = null
        override fun leave() {}
        override fun watchDeviceWifi(onChange: (String?) -> Unit) {}
        override fun watchInternet(onOnline: () -> Unit) {}
        override fun isWifiEnabled() = true
        override fun connectedSsid(): String? = null
        override fun connectedBssid(): String? = null
        override fun cellularNetwork(): Route? = null
    }

    private class FixedLocation(private val fix: LocationFix?) : LocationSource {
        override fun lastKnown() = fix
        override suspend fun awaitFix(timeoutMs: Long) = fix
    }
}
