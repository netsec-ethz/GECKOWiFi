package com.thesis.geckowifi.di

import android.content.Context
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.thesis.geckowifi.data.local.HistoryStore
import com.thesis.geckowifi.data.local.InMemoryHistoryStore
import com.thesis.geckowifi.data.local.SharedPrefsTrustPreferenceStore
import com.thesis.geckowifi.data.local.PortalCheckLog
import com.thesis.geckowifi.data.local.TrustPreferenceStore
import com.thesis.geckowifi.data.local.RegistrationCache
import com.thesis.geckowifi.data.local.SharedPrefsRegistrationCache
import com.thesis.geckowifi.data.local.SharedPrefsVerdictStore
import com.thesis.geckowifi.data.local.VerdictStore
import com.thesis.geckowifi.data.remote.MapServer
import com.thesis.geckowifi.enterprise.AccountStore
import com.thesis.geckowifi.enterprise.EnterpriseOnboarding
import com.thesis.geckowifi.enterprise.EnterpriseProfileInstaller
import com.thesis.geckowifi.enterprise.KeystoreAccountStore
import com.thesis.geckowifi.enterprise.SpecifierOnboardingSession
import com.thesis.geckowifi.enterprise.SuggestionProfileInstaller
import com.thesis.geckowifi.location.LocationProvider
import com.thesis.geckowifi.location.LocationSource
import com.thesis.geckowifi.network.NetworkObserver
import com.thesis.geckowifi.network.WifiEnvironment
import com.thesis.geckowifi.network.WifiInfoAssociation
import com.thesis.geckowifi.ui.VerificationViewModel
import com.thesis.geckowifi.verification.VerificationEngine
import com.thesis.geckowifi.verification.CertProbe
import com.thesis.geckowifi.verification.DecisionCache
import com.thesis.geckowifi.verification.GeoQueryEncoder
import java.io.File
import java.time.Clock

/**
 * What the UI needs from the wiring. [AndroidAppGraph] is the real device; a
 * simulated graph (instrumented tests, a demo build) replaces it through
 * [AppModule.install] before the activity starts.
 */
interface AppGraph {
    val portalCheckLog: PortalCheckLog
    val verificationViewModelFactory: ViewModelProvider.Factory
}

/** The graph the app runs with. The UI reads it through here only. */
object AppModule {

    @Volatile private var graph: AppGraph? = null

    /** Wires the real device, unless a graph was [installed][install] already. */
    fun init(context: Context) {
        if (graph == null) graph = AndroidAppGraph(context.applicationContext)
    }

    /** Replaces the wiring, e.g. with a simulated environment. Call before the activity starts. */
    fun install(replacement: AppGraph) {
        graph = replacement
    }

    private val current: AppGraph get() = checkNotNull(graph) { "AppModule.init() wasn't called" }

    val portalCheckLog: PortalCheckLog get() = current.portalCheckLog
    val verificationViewModelFactory: ViewModelProvider.Factory get() = current.verificationViewModelFactory
}

/**
 * The real device: Android's WiFi, location and suggestions, the build's map
 * server. [mapServer] and [clock] are parameters so the same wiring can run
 * against another map server.
 */
class AndroidAppGraph(
    private val appContext: Context,
    private val mapServer: MapServer = MapServer(),
    private val clock: Clock = Clock.systemDefaultZone()
) : AppGraph {

    val certProbe: CertProbe by lazy { CertProbe() }
    val decisionCache: DecisionCache by lazy { DecisionCache(clock = clock::millis) }
    val historyStore: HistoryStore by lazy { InMemoryHistoryStore() }
    val trustPreferences: TrustPreferenceStore by lazy {
        SharedPrefsTrustPreferenceStore(appContext.getSharedPreferences("gecko_prefs", Context.MODE_PRIVATE))
    }

    val locationProvider: LocationSource by lazy { LocationProvider(appContext) }
    val networkObserver: WifiEnvironment by lazy { NetworkObserver(appContext) }

    val geoQueryEncoder: GeoQueryEncoder by lazy { GeoQueryEncoder() }

    /** /sdcard/Android/data/com.thesis.geckowifi/files/portal-checks/ (adb-pullable, no permission needed). */
    override val portalCheckLog: PortalCheckLog by lazy {
        PortalCheckLog(File(appContext.getExternalFilesDir(null) ?: appContext.filesDir, "portal-checks"))
    }

    /** The user's enterprise accounts. The prefs file keeps the first prototype's name, so its account migrates. */
    val accountStore: AccountStore by lazy {
        KeystoreAccountStore(appContext.getSharedPreferences("gecko_eduroam", Context.MODE_PRIVATE))
    }

    val registrationCache: RegistrationCache by lazy {
        SharedPrefsRegistrationCache(appContext.getSharedPreferences("gecko_registrations", Context.MODE_PRIVATE))
    }

    val verdictStore: VerdictStore by lazy {
        SharedPrefsVerdictStore(appContext.getSharedPreferences("gecko_verdicts", Context.MODE_PRIVATE))
    }

    val profileInstaller: EnterpriseProfileInstaller by lazy { SuggestionProfileInstaller(appContext) }

    /**
     * Everything during onboarding is bound to the onboarding network with no
     * fallback to the default route: a fresh engine and cache per session, so
     * no earlier answer can stand in for this network's.
     */
    val enterpriseOnboarding: EnterpriseOnboarding by lazy {
        EnterpriseOnboarding(
            transport = SpecifierOnboardingSession(appContext),
            engineFor = { route ->
                VerificationEngine(mapServer.lookupClient(route, fallbackToDefault = false), CertProbe(),
                    DecisionCache(clock = clock::millis), geoQueryEncoder, clock::instant)
            },
            realmClientFor = { route -> mapServer.realmClient(route) },
            installer = profileInstaller,
            association = WifiInfoAssociation(appContext),
            serverKey = mapServer.publicKey,
            clock = clock::instant
        )
    }

    override val verificationViewModelFactory: ViewModelProvider.Factory = viewModelFactory {
        initializer {
            VerificationViewModel(
                networkObserver = networkObserver,
                locationProvider = locationProvider,
                certProbe = certProbe,
                decisionCache = decisionCache,
                geoQueryEncoder = geoQueryEncoder,
                historyStore = historyStore,
                trustPreferences = trustPreferences,
                checkLog = portalCheckLog,
                enterpriseOnboarding = enterpriseOnboarding,
                accountStore = accountStore,
                profileInstaller = profileInstaller,
                verdictStore = verdictStore,
                registrationCache = registrationCache,
                mapServer = mapServer,
                clock = clock
            )
        }
    }
}
