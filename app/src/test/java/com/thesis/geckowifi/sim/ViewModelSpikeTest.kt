package com.thesis.geckowifi.sim

import com.thesis.geckowifi.data.local.InMemoryHistoryStore
import com.thesis.geckowifi.data.local.InMemoryRegistrationCache
import com.thesis.geckowifi.data.local.InMemoryTrustPreferenceStore
import com.thesis.geckowifi.data.local.InMemoryVerdictStore
import com.thesis.geckowifi.location.LocationFix
import com.thesis.geckowifi.location.LocationSource
import com.thesis.geckowifi.network.Route
import com.thesis.geckowifi.network.ScannedNetwork
import com.thesis.geckowifi.network.WifiEnvironment
import com.thesis.geckowifi.sim.certs.geoCert
import com.thesis.geckowifi.sim.clock.MutableClock
import com.thesis.geckowifi.sim.map.MapBehaviour
import com.thesis.geckowifi.sim.map.SimMapServer
import com.thesis.geckowifi.ui.VerificationViewModel
import com.thesis.geckowifi.verification.CertProbe
import com.thesis.geckowifi.verification.DecisionCache
import com.thesis.geckowifi.verification.GeoQueryEncoder
import com.thesis.geckowifi.verification.LookupStatus
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExecutorCoroutineDispatcher
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.newSingleThreadContext
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.time.Duration

/**
 * Step 2 of hermetic-notes: proves the riskiest assumption of the harness
 * before building it. The real [VerificationViewModel] runs on the JVM
 * (Compose state, viewModelScope on a "main" thread), with the real engine,
 * GeckoClient and proof verification, against the simulated map server
 * (step 3). Only WiFi and location are stubs here; the simulated world
 * replaces them later.
 */
@OptIn(ExperimentalCoroutinesApi::class, DelicateCoroutinesApi::class)
class ViewModelSpikeTest {

    private lateinit var main: ExecutorCoroutineDispatcher
    private val clock = MutableClock()
    private val map = SimMapServer(clock)

    @Before
    fun setUp() {
        main = newSingleThreadContext("sim-main")
        Dispatchers.setMain(main)
        map.start()
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        main.close()
        map.close()
    }

    @Test
    fun `an unreachable map server is Unreachable, not nothing registered`() = runBlocking {
        map.behaviour = MapBehaviour.Http(503)
        val vm = newViewModel()
        onMain { vm.onPermissionResult(true) }
        awaitIdle(vm)

        assertEquals(LookupStatus.UNREACHABLE, vm.certLookup)
        assertTrue(vm.registeredHere.isEmpty())
        assertNull(vm.savedLookup)
        assertEquals(1, map.served.size)
    }

    @Test
    fun `a verified empty map is OK, saved at the simulated time`() = runBlocking {
        val vm = newViewModel()
        onMain { vm.onPermissionResult(true) }
        awaitIdle(vm)

        assertEquals(LookupStatus.OK, vm.certLookup)
        assertTrue(vm.registeredHere.isEmpty())
        assertNotNull(vm.savedLookup)
        val saved = vm.savedLookup!!
        assertEquals("saved at the simulated clock's time", clock.millis(), saved.fetchedAt)
        assertEquals(clock.millis(), saved.mapHeadMillis)
        assertEquals(listOf(SimMapServer.Endpoint.QUERY), map.served.map { it.endpoint })
    }

    @Test
    fun `a certificate registered here is shown`() = runBlocking {
        map.register(geoCert("cafe") { square(47.3769, 8.5417, 100.0); wifi { ssid = "Cafe" } })
        val vm = newViewModel()
        onMain { vm.onPermissionResult(true) }
        awaitIdle(vm)

        assertEquals(LookupStatus.OK, vm.certLookup)
        assertEquals(listOf("cafe"), vm.registeredHere.map { it.certificateId })
    }

    @Test
    fun `an answer signed with another key is untrusted`() = runBlocking {
        map.behaviour = MapBehaviour.WrongKey
        val vm = newViewModel()
        onMain { vm.onPermissionResult(true) }
        awaitIdle(vm)

        assertEquals(LookupStatus.UNTRUSTED, vm.certLookup)
        assertNull("a failed proof is never saved", vm.savedLookup)
    }

    @Test
    fun `the saved answer expires on the simulated clock`() = runBlocking {
        val vm = newViewModel()
        onMain { vm.onPermissionResult(true) }
        awaitIdle(vm)
        assertNotNull(vm.savedLookup)

        // Map server gone; 30 minutes later the saved answer still stands in.
        map.behaviour = MapBehaviour.Unreachable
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
            mapServer = map.mapServer(),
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
