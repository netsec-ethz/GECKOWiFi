package com.thesis.geckowifi.enterprise

import android.os.Build
import com.thesis.geckowifi.data.model.VerificationResult
import com.thesis.geckowifi.data.model.AdvertisedSecurity
import com.thesis.geckowifi.network.Association
import com.thesis.geckowifi.network.AssociationSource
import com.thesis.geckowifi.network.Route
import com.thesis.geckowifi.network.RsnProfile
import com.thesis.geckowifi.network.admissibleModes
import com.thesis.geckowifi.network.negotiatedFits
import com.thesis.geckowifi.verification.VerificationEngine
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import com.thesis.geckowifi.data.remote.PinnedServerKey
import java.security.PublicKey
import java.time.Instant

/** The steps of an enterprise connection, as the user sees them. */
enum class EnterpriseStep {
    /** Onboarding session with the public GECKO identity and the site query over it. */
    CHECK_NETWORK,
    /** Login-server details for the saved accounts: registration and realm records from the map. */
    CONFIRM_SERVER,
    /** Pinned profile installed, waiting for Android to join with it. */
    CONNECT
}

/** Device location for the site query. */
data class QueryArea(val lat: Double, val lng: Double, val radiusMeters: Int)

/** An access point of the target SSID, from the scan. */
data class EnterpriseTarget(
    val ssid: String,
    val bssid: String?,
    /** What the access point claims in its beacon; decides the 802.1X type to request ([chooseEnterpriseSecurity]). */
    val profile: RsnProfile
) {
    val advertised: AdvertisedSecurity get() = AdvertisedSecurity(profile.admissibleModes(), profile.mfpr)
}

/** What the onboarding session found out (phase 1); no secret was involved. */
data class OnboardingReport(
    /** Why no onboarding session came up; null if it did. */
    val onboardingFailure: String?,
    val siteResult: VerificationResult?,
    /** Null if the site isn't registered as an enterprise network (or couldn't be checked). */
    val site: EnterpriseSite?,
    val checks: List<PinCheck>,
    /** Milliseconds since the start at which each step began. */
    val timings: List<Pair<EnterpriseStep, Long>> = emptyList(),
    /** Onboarding session, or a saved registration. */
    val source: DataSource = DataSource.Onboarding,
    /** Verified map answers with realm records fetched over the session, realm to the answer's bytes, for saving. */
    val fetchedRecords: Map<String, ByteArray> = emptyMap()
)

data class ConnectOutcome(
    val install: InstallOutcome,
    val connected: Boolean?,
    /**
     * The access point and mode actually negotiated, read after connecting. The pinned
     * profile is a suggestion for the whole SSID, so Android picks the access point itself:
     * it need not be the target. Null if not connected or unknown.
     */
    val joined: Association? = null,
    /** Set when the negotiated mode was weaker than registered; the profile was removed again. */
    val downgrade: String? = null,
    /** Set when the platform reported that signing in with the pinned profile failed (see [ConnectWait.Refused]). */
    val refusedSignIn: String? = null
)

/**
 * Onboarding to any enterprise network, in two phases:
 *
 * 1. [check]: onboarding session with the public GECKO identity → site query
 *    → login-server details for every saved account that fits (local: from
 *    the registration; visitor: the realm's record of the site's federation,
 *    from the map's named tree, fetched in parallel) → session released. No
 *    secret involved.
 * 2. [connect]: for the account [decide] picked (or the user chose), the pinned
 *    profile via [EnterpriseProfileBuilder], then wait for Android to join.
 *
 * The platform steps are behind [transport] and [installer], so an
 * implementation inside the OS can replace them.
 */
class EnterpriseOnboarding(
    private val transport: OnboardingTransport,
    /** An engine whose map client is bound to the onboarding network, without fallback. */
    private val engineFor: (Route) -> VerificationEngine,
    private val realmClientFor: (Route) -> RealmRecordClient,
    private val installer: EnterpriseProfileInstaller,
    /** Reads what was negotiated after connecting (platform-specific, like [transport] and [installer]). */
    private val association: AssociationSource,
    /** The map server's key, against which saved realm answers are verified again. */
    private val serverKey: () -> PublicKey = { PinnedServerKey.publicKey },
    private val clock: () -> Instant = Instant::now,
    // Measured in the lab (Router A's hostapd log): association to EAP success takes under 1 s;
    // against an impostor Android gives up after 3-4 attempts within ~5 s and then sends
    // nothing more. The rest is Android: scan, the approval dialog (onboarding),
    // DHCP, and for the suggestion its own join schedule. 30 s leaves room for a user
    // tapping the dialog; a refused sign-in on the saved path ends early (ConnectWait.Refused).
    private val onboardingTimeoutMs: Int = 20_000,
    private val connectTimeoutMs: Long = 20_000,
    private val sdkInt: Int = Build.VERSION.SDK_INT
) {
    /** Phase 1 from a saved registration, without onboarding; see [checkSaved]. */
    fun checkSaved(
        target: EnterpriseTarget,
        certificates: List<com.thesis.geckowifi.data.model.GeoCertificate>,
        accounts: List<AccountInfo>,
        savedAnswer: (realm: String) -> ByteArray?,
        source: DataSource.Saved
    ): OnboardingReport = checkSaved(target, certificates, accounts, savedAnswer, source, serverKey(), clock())

    suspend fun check(
        target: EnterpriseTarget,
        area: QueryArea,
        accounts: List<AccountInfo>,
        onStep: (EnterpriseStep) -> Unit = {}
    ): OnboardingReport {
        val started = System.currentTimeMillis()
        val timings = mutableListOf<Pair<EnterpriseStep, Long>>()
        val step = { s: EnterpriseStep -> timings += s to (System.currentTimeMillis() - started); onStep(s) }

        // Registration not known yet: the onboarding session sends nothing secret, so the beacon decides.
        val security = when (val choice = chooseEnterpriseSecurity(null, target.profile, sdkInt)) {
            is SecurityChoice.Refused -> return OnboardingReport(choice.reason, null, null, emptyList())
            is SecurityChoice.Use -> choice.specifier
        }
        step(EnterpriseStep.CHECK_NETWORK)
        val session = transport.withOnboardingNetwork(OnboardingTarget(target.ssid, target.bssid, security), onboardingTimeoutMs) { network ->
            val siteCheck = engineFor(network).checkAdvertisedSite(
                "enterprise:${target.bssid ?: target.ssid}", target.ssid, target.advertised,
                area.lat, area.lng, null, area.radiusMeters
            )
            val site = EnterpriseSite.from(target.ssid, siteCheck.certificates)
            step(EnterpriseStep.CONFIRM_SERVER)
            val matches = site?.let { matchAccounts(it, accounts) }.orEmpty()
            // One answer per realm holds its records of every federation.
            val realms = matches.filterIsInstance<AccountMatch.Visitor>().mapNotNull { it.account.realm }.distinct()
            val client = realmClientFor(network)
            val fetches = coroutineScope {
                realms.map { realm -> async { realm to client.fetch(realm) } }.awaitAll().toMap()
            }
            val checks = matches.map { pinsFor(it, site!!, fetches) }
            // Absence too: it replaces a saved answer the realm has since withdrawn.
            val fetched = fetches.mapNotNull { (realm, f) -> (f as? RealmFetch.Fetched)?.let { realm to it.bytes } }.toMap()
            OnboardingReport(null, siteCheck.result, site, checks, fetchedRecords = fetched)
        }
        return when (session) {
            is OnboardingOutcome.Failed -> OnboardingReport(session.reason, null, null, emptyList(), timings)
            is OnboardingOutcome.Done -> session.value.copy(timings = timings.toList())
        }
    }

    private fun pinsFor(match: AccountMatch, site: EnterpriseSite, fetches: Map<String, RealmFetch>): PinCheck {
        val realm = match.account.realm!!
        return when (match) {
            is AccountMatch.Local -> when (val r = site.localPins(realm)) {
                is PinResult.Ok -> PinCheck.Pinned(match, r.pins)
                // Came with the map proof: incomplete, not forged.
                is PinResult.Rejected -> PinCheck.Rejected(match, r.reason, hostile = false)
            }
            is AccountMatch.Visitor -> when (val f = fetches.getValue(realm)) {
                is RealmFetch.Fetched -> visitorCheck(match, f.answer, clock())
                is RealmFetch.ProofFailure -> PinCheck.Rejected(match, "the map server's answer for $realm doesn't verify: ${f.reason}", hostile = true)
                is RealmFetch.Unreachable -> PinCheck.Missing(match, "map server not reachable over this network: ${f.cause}", MissingCause.UNREACHABLE)
            }
        }
    }

    /** Phase 2. Throws [CredentialsRefused] if [pins] don't belong to [account] or [site]'s federation. */
    suspend fun connect(
        target: EnterpriseTarget,
        site: EnterpriseSite,
        account: EnterpriseAccount,
        pins: AuthenticatedEapPins,
        onStep: (EnterpriseStep) -> Unit = {}
    ): ConnectOutcome {
        onStep(EnterpriseStep.CONNECT)
        val security = when (val choice = chooseEnterpriseSecurity(site.authModes.ifEmpty { null }, target.profile, sdkInt)) {
            is SecurityChoice.Refused -> return ConnectOutcome(InstallOutcome.Failed(choice.reason), null)
            is SecurityChoice.Use -> choice.suggestions
        }
        val install = EnterpriseProfileBuilder.install(pins, account, TargetNetwork(target.ssid, security, site.federation), installer)
        if (install !is InstallOutcome.Installed) return ConnectOutcome(install, null)
        when (val wait = installer.awaitConnected(target.ssid, connectTimeoutMs)) {
            is ConnectWait.Refused -> return ConnectOutcome(install, false, refusedSignIn = wait.reason)
            ConnectWait.TimedOut -> return ConnectOutcome(install, false)
            ConnectWait.Connected -> Unit
        }
        // The beacon was a claim; what was negotiated is the authenticated answer.
        val joined = association.current()
        val mode = joined?.mode
        if (mode != null && !negotiatedFits(site.authModes, mode)) {
            installer.remove(target.ssid)
            val registered = site.authModes.sorted().joinToString { it.wire }
            return ConnectOutcome(install, false, joined,
                downgrade = "negotiated ${mode.wire} with ${joined.bssid ?: "the access point"}, but $registered is registered; GECKO removed the profile")
        }
        return ConnectOutcome(install, true, joined)
    }
}

/**
 * A visitor's check from a verified realm answer: pinned from the record of
 * the site's federation, or [MissingCause.NO_RECORD] when the map proves the
 * realm has none there. A record that can't be used (expired, unreadable)
 * passed the map's proof, so it is broken, not forged.
 */
internal fun visitorCheck(match: AccountMatch.Visitor, answer: RealmAnswer, now: Instant): PinCheck {
    val realm = answer.realm
    if (answer.recordsOf(match.federation).isEmpty()) {
        val elsewhere = answer.federations
        return PinCheck.Missing(
            match,
            if (elsewhere.isEmpty()) "the map has no record for $realm"
            else "the map has records for $realm in ${elsewhere.joinToString()}, not in ${match.federation}",
            MissingCause.NO_RECORD
        )
    }
    return when (val r = AuthenticatedEapPins.fromRealmAnswer(answer, match.federation, realm, now)) {
        is PinResult.Ok -> PinCheck.Pinned(match, r.pins)
        is PinResult.Rejected -> PinCheck.Rejected(match, r.reason, hostile = false)
    }
}
