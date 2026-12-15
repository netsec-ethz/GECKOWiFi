package com.thesis.geckowifi.enterprise

import com.thesis.geckowifi.data.local.SavedLookup
import com.thesis.geckowifi.data.model.GeoCertificate
import com.thesis.geckowifi.data.model.VerificationResult
import com.thesis.geckowifi.data.model.VerificationState
import com.thesis.geckowifi.verification.AdvertisedMatch
import com.thesis.geckowifi.verification.appliesAt
import com.thesis.geckowifi.verification.coversLocation
import com.thesis.geckowifi.verification.matchAdvertised
import com.thesis.geckowifi.data.remote.PinnedServerKey
import com.thesis.geckowifi.geopki.crypto.GeoPkiVerificationException
import java.security.PublicKey
import java.time.Duration
import java.time.Instant

/**
 * Where the registration and pins of an enterprise check came from:
 * GECKO's onboarding session at the network,
 * or a verified answer the app saved earlier over another connection.
 */
sealed interface DataSource {
    data object Onboarding : DataSource

    /** [fetchedAt] epoch millis, [via] the connection the map answer came over. */
    data class Saved(val fetchedAt: Long, val via: String) : DataSource
}

/**
 * How old a saved registration may be and still replace onboarding.
 * Against an active attacker a saved answer is hardly weaker than a fresh one
 * (map-head freshness is unsolved either way); the limit is for honest changes,
 * such as an operator rotating its certificate or a revoked registration.
 */
val SAVED_REGISTRATION_MAX_AGE: Duration = Duration.ofHours(2)

/**
 * How old a saved realm answer may be and still replace a fetch. A realm's
 * record changes rarely (a new CA, a new server name) and expires on its own,
 * so it is kept far longer than a site's registration; it is refreshed after
 * [REALM_ANSWER_REFRESH_AFTER] whenever the map server is reachable.
 */
val REALM_ANSWER_MAX_AGE: Duration = Duration.ofDays(30)

/** When a saved realm answer is fetched again while the map server is reachable. */
val REALM_ANSWER_REFRESH_AFTER: Duration = Duration.ofDays(1)

/**
 * The saved registrations that let GECKO skip onboarding for [ssid] here and
 * now, or null: the saved answer must [apply][appliesAt] here (not older than
 * [maxAge], fetched for an area containing the device's position), and
 * among its certificates for [ssid] that are valid now and whose area reaches
 * the device's position, at least one registers an enterprise network.
 * Returns every applicable certificate for [ssid] (also non-enterprise ones),
 * so the security-type comparison sees the whole registration.
 */
fun usableSavedRegistration(
    saved: SavedLookup?,
    ssid: String,
    lat: Double,
    lng: Double,
    radiusMeters: Int,
    now: Instant,
    maxAge: Duration = SAVED_REGISTRATION_MAX_AGE
): List<GeoCertificate>? {
    if (saved == null || !saved.appliesAt(lat, lng, radiusMeters, now, maxAge)) return null
    val applicable = saved.certificates.filter {
        it.wifi.ssid.equals(ssid, ignoreCase = true) && it.isValidAt(now) && it.isEvaluable() &&
            it.coversLocation(lat, lng, radiusMeters)
    }
    return applicable.takeIf { certs -> certs.any { it.wifi.enterprise != null } }
}

/**
 * Phase 1 without onboarding: the same matching as [EnterpriseOnboarding.check],
 * on a saved registration and saved realm answers. [certificates] come from
 * [usableSavedRegistration]; [savedAnswer] returns the bytes of a saved map
 * answer for a realm (verified again here against [serverKey], its record's
 * federation and expiry checked against [now]). A visitor whose saved answer
 * is missing, or has no usable record for the site's federation (the realm
 * may have one by now), ends up [PinCheck.Missing] with
 * [MissingCause.NOT_SAVED], which the caller can answer with onboarding.
 */
fun checkSaved(
    target: EnterpriseTarget,
    certificates: List<GeoCertificate>,
    accounts: List<AccountInfo>,
    savedAnswer: (realm: String) -> ByteArray?,
    source: DataSource.Saved,
    serverKey: PublicKey = PinnedServerKey.publicKey,
    now: Instant = Instant.now()
): OnboardingReport {
    val match = matchAdvertised(target.ssid, target.advertised, certificates)
    val siteResult = if (match is AdvertisedMatch.Mismatch) VerificationResult(
        VerificationState.CONFLICT, target.ssid,
        reason = "network advertises ${match.advertised.joinToString { it.wire }}, but is registered as ${match.registered.joinToString()} (saved registration)"
    ) else VerificationResult(
        VerificationState.REGISTERED, target.ssid,
        matchedCertificateId = certificates.firstOrNull { it.wifi.enterprise != null }?.certificateId,
        reason = "registered here (saved registration)"
    )
    val site = EnterpriseSite.from(target.ssid, certificates)
    val checks = site?.let { matchAccounts(it, accounts) }.orEmpty().map { m ->
        val realm = m.account.realm!!
        when (m) {
            is AccountMatch.Local -> when (val r = site!!.localPins(realm)) {
                is PinResult.Ok -> PinCheck.Pinned(m, r.pins)
                is PinResult.Rejected -> PinCheck.Rejected(m, r.reason, hostile = false)
            }
            is AccountMatch.Visitor -> {
                val bytes = savedAnswer(realm)
                val answer = bytes?.let {
                    try {
                        RealmAnswer.verify(it, realm, serverKey)
                    } catch (e: GeoPkiVerificationException) {
                        // Never used. It came from the app's own storage, not from this network, so it says
                        // nothing about the network (a key change after an update, corrupted storage): treated
                        // as not saved, so onboarding or the next refresh fetches it again and a live answer decides.
                        return@map PinCheck.Missing(m, "the saved answer for $realm doesn't verify any more (${e.message})", MissingCause.NOT_SAVED)
                    }
                }
                when (val check = answer?.let { visitorCheck(m, it, now) }) {
                    null -> PinCheck.Missing(m, "no saved record for $realm", MissingCause.NOT_SAVED)
                    is PinCheck.Pinned -> check
                    is PinCheck.Rejected -> PinCheck.Missing(m, "saved record for $realm not usable: ${check.reason}", MissingCause.NOT_SAVED)
                    is PinCheck.Missing -> check.copy(reason = "saved answer: ${check.reason}", cause = MissingCause.NOT_SAVED)
                }
            }
        }
    }
    return OnboardingReport(null, siteResult, site, checks, source = source)
}
