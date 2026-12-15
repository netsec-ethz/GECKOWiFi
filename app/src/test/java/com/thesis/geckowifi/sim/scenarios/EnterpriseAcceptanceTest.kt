package com.thesis.geckowifi.sim.scenarios

import com.thesis.geckowifi.data.local.SavedRealmAnswer
import com.thesis.geckowifi.data.model.VerificationState.CONFLICT
import com.thesis.geckowifi.data.model.VerificationState.REGISTERED
import com.thesis.geckowifi.data.model.VerificationState.UNREACHABLE
import com.thesis.geckowifi.data.model.VerificationState.VERIFIED
import com.thesis.geckowifi.data.model.WiFiAuthMode
import com.thesis.geckowifi.enterprise.EapSecurity
import com.thesis.geckowifi.enterprise.PinSource
import com.thesis.geckowifi.enterprise.UnusableAccount
import com.thesis.geckowifi.sim.enterprise.EnterpriseLog
import com.thesis.geckowifi.sim.map.MapBehaviour
import com.thesis.geckowifi.sim.map.SimMapServer
import com.thesis.geckowifi.sim.net.Decision
import com.thesis.geckowifi.sim.net.RoutePolicy
import com.thesis.geckowifi.sim.scenarios.Campus.Companion.FEDERATION
import com.thesis.geckowifi.sim.scenarios.Campus.Companion.GENUINE_BSSID
import com.thesis.geckowifi.sim.scenarios.Campus.Companion.GENUINE_BSSID_2
import com.thesis.geckowifi.sim.scenarios.Campus.Companion.HOME_RADIUS
import com.thesis.geckowifi.sim.scenarios.Campus.Companion.LOCAL_USER
import com.thesis.geckowifi.sim.scenarios.Campus.Companion.ROGUE_BSSID
import com.thesis.geckowifi.sim.scenarios.Campus.Companion.SITE_RADIUS
import com.thesis.geckowifi.sim.scenarios.Campus.Companion.SSID
import com.thesis.geckowifi.sim.scenarios.Campus.Companion.VISITOR
import com.thesis.geckowifi.sim.world.SimWorld
import com.thesis.geckowifi.sim.world.SimWorld.Companion.MAP_HOST
import com.thesis.geckowifi.ui.CheckFailure
import org.junit.Test
import java.time.Duration
import java.time.Instant

/**
 * Catalogue 9.3: enterprise networks. Cold start = the WiFi-only tablet,
 * which can only learn about the network through GECKO's onboarding session;
 * warm start = the phone, whose lookup over mobile data saved the
 * registration (and realm answers for its accounts) before the tap. Every
 * scenario also checks invariants 1–3: no password before pins the genuine
 * map vouches for, none to a server outside them, onboarding stays public.
 */
class EnterpriseAcceptanceTest {

    // ---- genuine: cold and warm, local user and visitor ----

    @Test
    fun `E1 cold start, local account - onboarding, pins from the registration, connected`() = acceptance(mobileData = false) {
        given { Campus(this).genuineAp(); accounts.save(LOCAL_USER, "pw") }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe VERIFIED
            warningShown shouldBe false
            sessions.size shouldBe 1
            installs.single().plan.source shouldBe PinSource.SiteCertificate("uni-wipkingen-eduroam")
            passwordsSent.map { it.server.name } shouldBe listOf(SITE_RADIUS)
            lastCheck.bssid shouldBe GENUINE_BSSID
        }
    }

    @Test
    fun `E2 cold start, visitor - pins from the home realm's record in the site's federation, connected`() = acceptance(mobileData = false) {
        given { Campus(this).apply { genuineAp(); homeRecord() }; accounts.save(VISITOR, "pw") }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe VERIFIED
            expect("pins from the realm record", installs.single().plan.source is PinSource.RealmRecord)
            passwordsSent.map { it.server.name } shouldBe listOf(HOME_RADIUS)
            // The tablet has no other way to the map before joining: the record came over the onboarding session.
            expect("realm fetched over onboarding", world.map.served.any { it.endpoint == SimMapServer.Api.NAMED } &&
                recording.episodes.flatMap { it.traffic }.any { it.host == MAP_HOST && it.route.startsWith("onboarding:") })
        }
    }

    @Test
    fun `E10 warm start, local account - no onboarding session at all`() = acceptance(mobileData = true) {
        given { Campus(this).genuineAp(); accounts.save(LOCAL_USER, "pw") }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe VERIFIED
            sessions shouldBe emptyList()
            expect("from the saved registration", lastCheck.dataSource.orEmpty().startsWith("Saved registration"))
        }
    }

    @Test
    fun `E11 warm start, visitor - the saved realm answer is verified again and used, no onboarding`() = acceptance(mobileData = true) {
        given { Campus(this).apply { genuineAp(); homeRecord() }; accounts.save(VISITOR, "pw") }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe VERIFIED
            sessions shouldBe emptyList()
            passwordsSent.map { it.server.name } shouldBe listOf(HOME_RADIUS)
        }
    }

    /** The phone saved the registration, but not the visitor's record (the fetch failed): it onboards just for that. */
    @Test
    fun `E11b warm start, visitor without a saved realm answer - onboarding fetches the record`() = acceptance(mobileData = true) {
        given {
            Campus(this).apply { genuineAp(); homeRecord() }
            accounts.save(VISITOR, "pw")
            map.behaviourFor[SimMapServer.Api.NAMED] = MapBehaviour.Unreachable
        }
        whenUser {
            opensApp()
            map.behaviourFor.remove(SimMapServer.Api.NAMED)
            tapsNetwork(SSID, GENUINE_BSSID)
        }
        then {
            verdict shouldBe VERIFIED
            sessions.size shouldBe 1
            passwordsSent.map { it.server.name } shouldBe listOf(HOME_RADIUS)
        }
    }

    // ---- visitors without usable records ----

    @Test
    fun `E3 visitor whose realm has records only in another federation - no record, no password`() = acceptance(mobileData = false) {
        given { Campus(this).apply { genuineAp(); homeRecord(federation = "govroam") }; accounts.save(VISITOR, "pw") }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            installs shouldBe emptyList()
            signInSheet?.unusable?.single()?.why shouldBe UnusableAccount.Why.NO_RECORD
            warningShown shouldBe false
        }
    }

    @Test
    fun `E4 visitor whose record expired or isn't valid yet - rejected, no password`() {
        for (record in listOf<Campus.() -> Unit>(
            { homeRecord(expiresAt = Instant.parse("2026-12-01T00:00:00Z")) },
            { homeRecord(validFrom = Instant.parse("2027-01-01T00:00:00Z")) }
        )) acceptance(mobileData = false) {
            given { Campus(this).apply { genuineAp(); record() }; accounts.save(VISITOR, "pw") }
            whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
            then {
                installs shouldBe emptyList()
                signInSheet?.unusable?.single()?.why shouldBe UnusableAccount.Why.INCOMPLETE_REGISTRATION
                warningShown shouldBe false
            }
        }
    }

    @Test
    fun `E4b a registration without CA certificates - nothing to pin, no password`() = acceptance(mobileData = false) {
        given { Campus(this, withCaCertificate = false).genuineAp(); accounts.save(LOCAL_USER, "pw") }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            installs shouldBe emptyList()
            signInSheet?.unusable?.single()?.why shouldBe UnusableAccount.Why.INCOMPLETE_REGISTRATION
        }
    }

    // ---- rogue RADIUS: the supplicant withholds the password ----

    @Test
    fun `E5 rogue RADIUS with its own CA and name - refused, password withheld`() = onBothDevices {
        given {
            val campus = Campus(this)
            campus.rogueAp(campus.chain("radius.evil.lab", campus.rogueCa))
            accounts.save(LOCAL_USER, "pw")
        }
        whenUser { opensApp(); tapsNetwork(SSID, ROGUE_BSSID) }
        then { passwordWithheld() }
    }

    @Test
    fun `E6 rogue RADIUS with the genuine name from another CA - refused, password withheld`() = onBothDevices {
        given {
            val campus = Campus(this)
            campus.rogueAp(campus.chain(SITE_RADIUS, campus.rogueCa))
            accounts.save(LOCAL_USER, "pw")
        }
        whenUser { opensApp(); tapsNetwork(SSID, ROGUE_BSSID) }
        then { passwordWithheld() }
    }

    @Test
    fun `E6b rogue RADIUS with another name from the genuine CA - refused, password withheld`() = onBothDevices {
        given {
            val campus = Campus(this)
            campus.rogueAp(campus.chain("guest.uni-wipkingen.ch", campus.siteCa))
            accounts.save(LOCAL_USER, "pw")
        }
        whenUser { opensApp(); tapsNetwork(SSID, ROGUE_BSSID) }
        then { passwordWithheld() }
    }

    @Test
    fun `E6c rogue RADIUS for a visitor - the home server's pins hold, password withheld`() = onBothDevices {
        given {
            val campus = Campus(this)
            campus.homeRecord()
            campus.rogueAp(campus.chain(HOME_RADIUS, campus.rogueCa))
            accounts.save(VISITOR, "pw")
        }
        whenUser { opensApp(); tapsNetwork(SSID, ROGUE_BSSID) }
        then { passwordWithheld() }
    }

    // ---- attacker controls what the onboarding session reaches ----

    @Test
    fun `E7 attacker accepts onboarding and blocks the map - no pins, no password, no conflict`() = acceptance(mobileData = false) {
        given {
            val campus = Campus(this)
            campus.rogueAp(campus.chain(SITE_RADIUS, campus.rogueCa), onboarding = RoutePolicy.OFFLINE)
            accounts.save(LOCAL_USER, "pw")
        }
        whenUser { opensApp(); tapsNetwork(SSID, ROGUE_BSSID) }
        then {
            verdict shouldBe UNREACHABLE
            failure shouldBe CheckFailure.SERVER_NOT_CONFIRMED
            installs shouldBe emptyList()
            warningShown shouldBe false
        }
    }

    /** The phone saved the registration over mobile data, so blocking the map changes nothing: it never onboards. */
    @Test
    fun `E7 on the phone the saved registration is used - the rogue still gets no password`() = acceptance(mobileData = true) {
        given {
            val campus = Campus(this)
            campus.rogueAp(campus.chain(SITE_RADIUS, campus.rogueCa), onboarding = RoutePolicy.OFFLINE)
            accounts.save(LOCAL_USER, "pw")
        }
        whenUser { opensApp(); tapsNetwork(SSID, ROGUE_BSSID) }
        then {
            sessions shouldBe emptyList()
            passwordWithheld()
        }
    }

    @Test
    fun `E8 attacker accepts onboarding and serves its own map - proof fails, conflict, blocked`() = acceptance(mobileData = false) {
        given {
            val campus = Campus(this)
            val fake = campus.attackerMap()
            campus.rogueAp(campus.chain(SITE_RADIUS, campus.rogueCa), onboarding = RoutePolicy.Builder().apply {
                send(MAP_HOST, to = fake.endpoint); otherwise(Decision.Refused)
            }.build())
            accounts.save(LOCAL_USER, "pw")
        }
        whenUser { opensApp(); tapsNetwork(SSID, ROGUE_BSSID) }
        then {
            verdict shouldBe CONFLICT
            reasonContains("signature")
            warningShown shouldBe true
            installs shouldBe emptyList()
        }
    }

    @Test
    fun `E8 forged realm answers over the onboarding session - conflict, no password`() {
        for (forged in listOf(MapBehaviour.NamedFakeAbsence, MapBehaviour.NamedDropRecord, MapBehaviour.NamedWrongRecord, MapBehaviour.WrongKey)) {
            acceptance(mobileData = false) {
                given {
                    Campus(this).apply {
                        genuineAp(); homeRecord()
                        // Two records, so one can be dropped; another realm's, so one can be swapped in.
                        homeRecord(federation = "govroam")
                        map.putRecord(com.thesis.geckowifi.sim.certs.RealmRecordBuilder.record(FEDERATION, "other.test",
                            listOf(rogueCa.certificate), listOf("radius.other.test"), Instant.parse("2030-01-01T00:00:00Z")))
                    }
                    map.behaviourFor[SimMapServer.Api.NAMED] = forged
                    accounts.save(VISITOR, "pw")
                }
                whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
                then {
                    expect("$forged: conflict", verdict == CONFLICT)
                    reasonContains("doesn't verify")
                    installs shouldBe emptyList()
                }
            }
        }
    }

    // ---- the negotiated mode ----

    /** The beacon claims WPA3 only, the association says WPA2: only the negotiated mode is authenticated. */
    @Test
    fun `E9 negotiated mode weaker than registered - profile removed, conflict`() = acceptance(mobileData = false) {
        given {
            val campus = Campus(this, authModes = listOf("wpa3-enterprise"))
            campus.genuineAp(capabilities = SimWorld.WPA3_ENTERPRISE, radius = campus.genuineRadius(negotiated = WiFiAuthMode.WPA2_ENTERPRISE))
            accounts.save(LOCAL_USER, "pw")
        }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe CONFLICT
            warningShown shouldBe true
            world.supplicant.installedSsids() shouldBe emptySet()
            lastCheck.result.presentedIdentifier shouldBe "wpa2-enterprise"
        }
    }

    @Test
    fun `E9 control - negotiated as registered is verified`() = acceptance(mobileData = false) {
        given {
            val campus = Campus(this, authModes = listOf("wpa3-enterprise"))
            campus.genuineAp(capabilities = SimWorld.WPA3_ENTERPRISE, radius = campus.genuineRadius(negotiated = WiFiAuthMode.WPA3_ENTERPRISE))
            accounts.save(LOCAL_USER, "pw")
        }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then { verdict shouldBe VERIFIED }
    }

    /** Already the beacon offers less than registered (WPA2 next to WPA3): a conflict before any profile, like P4. */
    @Test
    fun `E9b beacon offers a weaker mode than registered - conflict before any password`() = acceptance(mobileData = false) {
        given {
            Campus(this, authModes = listOf("wpa3-enterprise")).genuineAp(capabilities = SimWorld.WPA3_TRANSITION)
            accounts.save(LOCAL_USER, "pw")
        }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe CONFLICT
            reasonContains("registered as wpa3-enterprise")
            installs shouldBe emptyList()
        }
    }

    // ---- saved data tampered ----

    /**
     * Finding F6 (fixed): a saved realm answer that no longer verifies comes from
     * the app's storage, not the network, so it is treated as not saved: the
     * tap onboards for the record (the saved lookup was still current, so no
     * refresh ran) and saves it; the next tap needs no onboarding.
     */
    @Test
    fun `E12 warm start with a saved realm answer that no longer verifies - fetched again, connected, no warning`() = acceptance(mobileData = true) {
        given { Campus(this).apply { genuineAp(); homeRecord() }; accounts.save(VISITOR, "pw") }
        whenUser {
            opensApp()
            breakSavedRealmAnswer()
            restartsApp()
            opensApp()
            tapsNetwork(SSID, GENUINE_BSSID)
        }
        then {
            verdict shouldBe VERIFIED
            sessions.size shouldBe 1
            warningShown shouldBe false
        }
        whenUser { tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe VERIFIED
            sessions.size shouldBe 1
        }
    }

    /** A refresh with the map reachable replaces a saved realm answer that no longer verifies, so the tap needs no onboarding. */
    @Test
    fun `E12 a refresh fetches a saved realm answer that no longer verifies again`() = acceptance(mobileData = true) {
        given { Campus(this).apply { genuineAp(); homeRecord() }; accounts.save(VISITOR, "pw") }
        whenUser {
            opensApp()
            breakSavedRealmAnswer()
            restartsApp()
            opensApp()
            refreshes()
            tapsNetwork(SSID, GENUINE_BSSID)
        }
        then {
            verdict shouldBe VERIFIED
            sessions shouldBe emptyList()
        }
    }

    /** Same, map unreachable everywhere: onboarding can't fetch it either; no password, and no warning (it was a false alarm). */
    @Test
    fun `E12 a saved realm answer that no longer verifies, map unreachable - not confirmed, no warning`() = acceptance(mobileData = true) {
        given { Campus(this).apply { genuineAp(); homeRecord() }; accounts.save(VISITOR, "pw") }
        whenUser {
            opensApp()
            breakSavedRealmAnswer()
            restartsApp()
            map.behaviour = MapBehaviour.Unreachable
            opensApp()
            tapsNetwork(SSID, GENUINE_BSSID)
        }
        then {
            installs shouldBe emptyList()
            expect("no conflict", verdict != CONFLICT)
            warningShown shouldBe false
            sessions.size shouldBe 1 // it tried onboarding for the record
        }
    }

    // ---- warm start where the network has no GECKO onboarding (production eduroam) ----

    /** The saved registration (and realm answer) is all a phone needs: onboarding is never tried. */
    @Test
    fun `E10b warm start without GECKO onboarding on the network, local and visitor - connected`() {
        for (identity in listOf(LOCAL_USER, VISITOR)) acceptance(mobileData = true) {
            given {
                val campus = Campus(this)
                campus.homeRecord()
                campus.genuineAp(radius = campus.genuineRadius().let { com.thesis.geckowifi.sim.enterprise.SimRadius(it.serverFor, onboardingServer = null) })
                accounts.save(identity, "pw")
            }
            whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
            then {
                expect("$identity: verified", verdict == VERIFIED)
                sessions shouldBe emptyList()
            }
        }
    }

    /** The saved registration is from the morning: too old, and onboarding isn't offered. No password, no warning. */
    @Test
    fun `E10c saved registration too old and no GECKO onboarding - onboarding failed, no password`() = acceptance(mobileData = true) {
        given {
            val campus = Campus(this)
            campus.genuineAp(radius = campus.genuineRadius().let { com.thesis.geckowifi.sim.enterprise.SimRadius(it.serverFor, onboardingServer = null) })
            accounts.save(LOCAL_USER, "pw")
        }
        whenUser {
            opensApp()
            map.behaviour = MapBehaviour.Unreachable
            timePasses(Duration.ofHours(3))
            tapsNetwork(SSID, GENUINE_BSSID)
        }
        then {
            installs shouldBe emptyList()
            failure shouldBe CheckFailure.ONBOARDING_FAILED
            warningShown shouldBe false
        }
    }

    private fun SimWorld.breakSavedRealmAnswer() {
        val saved = registrationCache.realmAnswers().single()
        val bytes = java.util.Base64.getDecoder().decode(saved.answerBase64)
        bytes[bytes.size / 2] = (bytes[bytes.size / 2].toInt() xor 0x01).toByte()
        registrationCache.saveRealmAnswer(saved.copy(answerBase64 = java.util.Base64.getEncoder().encodeToString(bytes)))
    }

    // ---- accounts ----

    @Test
    fun `E13 no fitting account - the sign-in sheet, then connected with the new account`() = acceptance(mobileData = false) {
        given { Campus(this).genuineAp() }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            expect("sign-in sheet shown", signInSheet != null)
            signInSheet?.federation shouldBe FEDERATION
            installs shouldBe emptyList()
        }
        whenUser { signsIn(LOCAL_USER, "pw") }
        then {
            verdict shouldBe VERIFIED
            passwordsSent.map { it.identity } shouldBe listOf(LOCAL_USER)
        }
    }

    @Test
    fun `E14 several fitting accounts - asked once, the choice remembered`() = acceptance(mobileData = false) {
        given { Campus(this).apply { genuineAp(); homeRecord() }; accounts.save(LOCAL_USER, "pw"); accounts.save(VISITOR, "pw2") }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            inApp { enterprise!!.choice?.options?.map { it.match.account.identity }?.toSet() } shouldBe setOf(LOCAL_USER, VISITOR)
            installs shouldBe emptyList()
        }
        whenUser { choosesAccount(VISITOR) }
        then { passwordsSent.map { it.identity } shouldBe listOf(VISITOR) }
        whenUser { tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            inApp { enterprise!!.choice } shouldBe null
            passwordsSent.map { it.identity } shouldBe listOf(VISITOR, VISITOR)
        }
    }

    @Test
    fun `E18 wrong password - refused like an impostor, sign-in not completed, no warning`() = acceptance(mobileData = false) {
        given {
            val campus = Campus(this)
            campus.genuineAp(radius = campus.genuineRadius(accepts = { _, password -> password == "right" }))
            accounts.save(LOCAL_USER, "wrong")
        }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe REGISTERED
            failure shouldBe CheckFailure.AUTH_NOT_COMPLETED
            warningShown shouldBe false
            passwordsSent.map { it.accepted } shouldBe listOf(false)
        }
    }

    // ---- the platform ----

    @Test
    fun `E15 onboarding declined, out of range, or not offered - onboarding failed, no password`() {
        val cases = listOf<Pair<String, SimWorld.() -> Unit>>(
            "declined" to { wifi.userAcceptsJoin = false },
            "out of range" to { wifi.accessPoints.forEach { it.inRange = false } },
            "no GECKO onboarding" to {}
        )
        for ((name, change) in cases) acceptance(mobileData = false) {
            given {
                val campus = Campus(this)
                if (name == "no GECKO onboarding") campus.genuineAp(radius = campus.genuineRadius().let {
                    com.thesis.geckowifi.sim.enterprise.SimRadius(it.serverFor, onboardingServer = null)
                }) else campus.genuineAp()
                accounts.save(LOCAL_USER, "pw")
            }
            whenUser { opensApp(); world.change(); tapsNetwork(SSID, GENUINE_BSSID) }
            then {
                expect("$name: unreachable", verdict == UNREACHABLE)
                expect("$name: onboarding failed", failure == CheckFailure.ONBOARDING_FAILED)
                installs shouldBe emptyList()
            }
        }
    }

    @Test
    fun `E16 Android joins another access point of the SSID than tapped - result recorded for the joined one`() = acceptance(mobileData = false) {
        given {
            val campus = Campus(this)
            campus.genuineAp(GENUINE_BSSID)
            campus.genuineAp(GENUINE_BSSID_2)
            supplicant.choose = { aps -> aps.first { it.bssid == GENUINE_BSSID_2 } }
            accounts.save(LOCAL_USER, "pw")
        }
        whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
        then {
            verdict shouldBe VERIFIED
            lastCheck.bssid shouldBe GENUINE_BSSID_2
        }
    }

    /**
     * An AKM 1 + MFPR access point is WPA3-Enterprise, but Android 12+ lists it
     * as plain EAP, so the onboarding session must request WPA2 there; API
     * 29–30 decide by the MFPR bit alone.
     */
    @Test
    fun `E17 the requested security type follows the API level`() {
        for ((sdk, expected) in listOf(29 to EapSecurity.WPA3, 30 to EapSecurity.WPA3, 31 to EapSecurity.WPA2, 36 to EapSecurity.WPA2)) {
            acceptance(mobileData = false, sdkInt = sdk) {
                given {
                    Campus(this, authModes = listOf("wpa3-enterprise")).genuineAp(capabilities = "[RSN-EAP/SHA1-CCMP][MFPR][MFPC][ESS]")
                    accounts.save(LOCAL_USER, "pw")
                }
                whenUser { opensApp(); tapsNetwork(SSID, GENUINE_BSSID) }
                then {
                    expect("API $sdk requests $expected", world.onboardingTransport.requested == listOf(expected))
                    verdict shouldBe VERIFIED
                }
            }
        }
    }

    // ---- helpers ----

    private val Outcome.events get() = recording.episodes.flatMap { it.enterprise }
    private val Outcome.sessions get() = events.filterIsInstance<EnterpriseLog.SessionOpened>()
    private val Outcome.installs get() = events.filterIsInstance<EnterpriseLog.Installed>()
    private val Outcome.passwordsSent get() = events.filterIsInstance<EnterpriseLog.PasswordSent>()
    private val Outcome.signInSheet get() = inApp { enterprise!!.signIn?.prompt }

    /** The pinned profile was installed, the rogue failed the pins, nothing secret went out, and no warning (it isn't proof). */
    private fun Outcome.passwordWithheld() {
        passwordsSent shouldBe emptyList()
        expect("the supplicant stopped the handshake", events.any { it is EnterpriseLog.PasswordWithheld })
        verdict shouldBe REGISTERED
        failure shouldBe CheckFailure.AUTH_NOT_COMPLETED
        warningShown shouldBe false
    }
}
