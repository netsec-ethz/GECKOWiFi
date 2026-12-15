package com.thesis.geckowifi.enterprise

import com.thesis.geckowifi.network.Route
import com.thesis.geckowifi.data.model.GeoCertificate
import com.thesis.geckowifi.data.model.VerificationResult
import com.thesis.geckowifi.data.model.VerificationState
import com.thesis.geckowifi.data.model.WiFiAuthMode
import com.thesis.geckowifi.network.Association
import com.thesis.geckowifi.network.AssociationSource
import com.thesis.geckowifi.network.RsnProfile
import com.thesis.geckowifi.enterprise.EnterpriseFixtures.answer
import com.thesis.geckowifi.enterprise.EnterpriseFixtures.now
import com.thesis.geckowifi.enterprise.EnterpriseFixtures.record
import com.thesis.geckowifi.enterprise.EnterpriseFixtures.serverKey
import com.thesis.geckowifi.enterprise.EnterpriseFixtures.sign
import com.thesis.geckowifi.enterprise.EnterpriseFixtures.verified
import com.thesis.geckowifi.enterprise.EnterpriseFixtures.siteCert
import com.thesis.geckowifi.verification.SiteCheck
import com.thesis.geckowifi.verification.VerificationEngine
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [EnterpriseOnboarding] on the demo scenes and the generic cases, with
 * the platform steps faked. In every blocking case the installer, the only
 * place a password goes, is never reached.
 */
class EnterpriseOnboardingTest {
    private val store = InMemoryAccountStore()
    private val alice = store.save("alice@homeuni.test", "s3cret")
    private val target = EnterpriseTarget("eduroam-lab", "96:83:c4:97:c2:3a", RsnProfile.fromCapabilities("[RSN-EAP/SHA1-CCMP][ESS]"))
    private val area = QueryArea(47.3765, 8.5482, 50)
    private val registered = VerificationResult(VerificationState.REGISTERED, "eduroam-lab", matchedCertificateId = "site-cert")

    private class FakeTransport(private val comesUp: Boolean) : OnboardingTransport {
        var ran = false
        override suspend fun <T> withOnboardingNetwork(target: OnboardingTarget, timeoutMs: Int, block: suspend (Route) -> T): OnboardingOutcome<T> {
            ran = true
            return if (comesUp) OnboardingOutcome.Done(block(mockk())) else OnboardingOutcome.Failed("certificate not valid")
        }
    }

    private val realmClient = mockk<RealmRecordClient>()

    /** What the client returns for a verified answer. */
    private fun fetched(bytes: ByteArray, realm: String = "homeuni.test") = RealmFetch.Fetched(bytes, verified(bytes, realm))

    private fun flow(
        transport: OnboardingTransport,
        site: SiteCheck,
        /** Realm to what fetching it gives; any other realm: the map proves it has no records. */
        records: Map<String, RealmFetch> = emptyMap(),
        installer: EnterpriseProfileInstaller = RecordingInstaller(),
        joined: Association? = null
    ): EnterpriseOnboarding {
        val engine = mockk<VerificationEngine>()
        coEvery { engine.checkAdvertisedSite(any(), any(), any(), any(), any(), any(), any()) } returns site
        coEvery { realmClient.fetch(any()) } answers {
            val realm = firstArg<String>()
            records[realm] ?: fetched(answer(emptyList(), realm), realm)
        }
        val association = object : AssociationSource { override suspend fun current() = joined }
        return EnterpriseOnboarding(transport, { engine }, { realmClient }, installer, association, serverKey = { serverKey.public }, clock = { now })
    }

    private fun eduroamSite(vararg extra: GeoCertificate) = SiteCheck(registered, listOf(siteCert("eduroam", emptyList())) + extra)

    private suspend fun EnterpriseOnboarding.run(accounts: List<AccountInfo> = store.accounts()): Pair<OnboardingReport, Decision> {
        val report = check(target, area, accounts)
        return report to decide(report.siteResult, report.site, report.checks, accounts, null)
    }

    @Test
    fun scene1_visitor_recordOfTheSitesFederation_proceedsAndConnects() = runTest {
        val installer = RecordingInstaller()
        val f = flow(FakeTransport(true), eduroamSite(), mapOf("homeuni.test" to fetched(sign(record()))), installer)
        val (report, decision) = f.run()

        val proceed = decision as Decision.Proceed
        assertEquals(alice, proceed.account)
        coVerify { realmClient.fetch("homeuni.test") }
        assertEquals(setOf("homeuni.test"), report.fetchedRecords.keys)

        val outcome = f.connect(target, report.site!!, store.load(alice.id)!!, proceed.pins)
        assertEquals(true, outcome.connected)
        val (plan, password) = installer.installed.single()
        assertEquals("s3cret", password)
        assertEquals(listOf("radius.homeuni.test"), plan.serverNames)
        assertEquals(EnterpriseStep.entries.take(2), report.timings.map { it.first })
    }

    @Test
    fun realmWithARecordInAnotherFederationOnly_hasNoRecordHere() = runTest {
        // The map proves the realm's records: only one for govroam, none for this eduroam site.
        val f = flow(FakeTransport(true), eduroamSite(), mapOf("homeuni.test" to fetched(sign(record(federation = "govroam")))))
        val (report, decision) = f.run()
        val missing = report.checks.single() as PinCheck.Missing
        assertEquals(MissingCause.NO_RECORD, missing.cause)
        assertTrue(missing.reason, missing.reason.contains("govroam"))
        assertEquals(UnusableAccount.Why.NO_RECORD, (decision as Decision.NeedAccount).prompt.unusable.single().why)
    }

    @Test
    fun realmWithoutRecords_provenAbsent_asksForAnotherAccount() = runTest {
        val (report, decision) = flow(FakeTransport(true), eduroamSite()).run()
        assertEquals(MissingCause.NO_RECORD, (report.checks.single() as PinCheck.Missing).cause)
        assertTrue(decision is Decision.NeedAccount)
        assertEquals(setOf("homeuni.test"), report.fetchedRecords.keys) // saved, so it replaces an older answer
    }

    @Test
    fun answerFailingItsProof_isTreatedAsTampering() = runTest {
        val f = flow(FakeTransport(true), eduroamSite(), mapOf("homeuni.test" to RealmFetch.ProofFailure("signature on the SMH is invalid")))
        val (report, decision) = f.run()
        assertTrue((decision as Decision.Block).hostile)
        assertTrue(report.fetchedRecords.isEmpty())
    }

    @Test
    fun mapUnreachableForTheRecord_isNotHostile() = runTest {
        val f = flow(FakeTransport(true), eduroamSite(), mapOf("homeuni.test" to RealmFetch.Unreachable("timeout")))
        val (_, decision) = f.run()
        assertFalse((decision as Decision.Block).hostile)
    }

    @Test
    fun govroamSite_usesTheGovroamRecord() = runTest {
        val site = SiteCheck(registered, listOf(siteCert("govroam", emptyList())))
        val both = answer(listOf(record(), record(federation = "govroam", names = listOf("radius-gov.homeuni.test"))))
        val f = flow(FakeTransport(true), site, mapOf("homeuni.test" to fetched(both)))
        val (_, decision) = f.run()
        val pins = (decision as Decision.Proceed).pins
        assertEquals("govroam", pins.federation)
        assertEquals(listOf("radius-gov.homeuni.test"), pins.serverNames)
    }

    @Test
    fun twoAccountsWithRecords_askWhichOne() = runTest {
        val bob = store.save("bob@otheruni.test", "pw2")
        val f = flow(FakeTransport(true), eduroamSite(), mapOf(
            "homeuni.test" to fetched(sign(record())),
            "otheruni.test" to fetched(answer(listOf(record(realm = "otheruni.test", outer = "anonymous@otheruni.test")), "otheruni.test"), "otheruni.test")
        ))
        val (_, decision) = f.run()
        assertEquals(setOf(alice, bob), (decision as Decision.ChooseAccount).options.map { it.match.account }.toSet())
    }

    @Test
    fun localAccount_takesPinsFromTheRegistration_withoutFetchingARecord() = runTest {
        val staff = store.save("carol@site.test", "pw3")
        val f = flow(FakeTransport(true), SiteCheck(registered, listOf(siteCert(null, listOf("site.test")))))
        val (_, decision) = f.run(listOf(staff))
        val proceed = decision as Decision.Proceed
        assertEquals(staff, proceed.account)
        assertTrue(proceed.pins.source is PinSource.SiteCertificate)
        coVerify(exactly = 0) { realmClient.fetch(any()) }
    }

    @Test
    fun noAccounts_asksForOne_afterLearningTheRegistration() = runTest {
        val f = flow(FakeTransport(true), eduroamSite())
        val (_, decision) = f.run(emptyList())
        assertEquals("eduroam", (decision as Decision.NeedAccount).prompt.federation)
    }

    @Test
    fun scene2_rogueCertificate_noOnboardingSession_nothingSent() = runTest {
        val f = flow(FakeTransport(false), eduroamSite())
        val (report, decision) = f.run()
        assertEquals("certificate not valid", report.onboardingFailure)
        assertTrue(decision is Decision.Block)
    }

    @Test
    fun scene3_withholding_mapUnreachable_nothingFetched() = runTest {
        val f = flow(FakeTransport(true), SiteCheck(VerificationResult(VerificationState.UNREACHABLE, "eduroam-lab", reason = "timeout")))
        val (report, decision) = f.run()
        assertNull(report.site)
        assertFalse((decision as Decision.Block).hostile)
        coVerify(exactly = 0) { realmClient.fetch(any()) }
    }

    @Test
    fun anySsid_isOnboarded_noNameAllowlist() = runTest {
        // Network without GECKO onboarding (e.g. production eduroam): the session simply fails, nothing secret is sent.
        val transport = FakeTransport(false)
        val report = flow(transport, eduroamSite()).check(target.copy(ssid = "eduroam"), area, store.accounts())
        assertTrue(transport.ran)
        assertEquals("certificate not valid", report.onboardingFailure)
    }

    /** The site registered WPA3-Enterprise only; the tapped AP is a transition AP, so connecting is allowed. */
    private fun siteRegistering(vararg modes: String) = EnterpriseSite.from("eduroam-lab",
        listOf(siteCert("eduroam", emptyList()).let { it.copy(wifi = it.wifi.copy(authModeNames = modes.toList())) }))!!
    private val transitionAp = target.copy(profile = RsnProfile.fromCapabilities("[RSN-EAP/SHA1+EAP/SHA256-CCMP][MFPC][ESS]"))

    @Test
    fun connect_reportsTheAccessPointAndModeActuallyNegotiated() = runTest {
        // Android picked another access point of the SSID than the tapped one: the outcome says which.
        val joined = Association("96:83:c4:97:c2:47", WiFiAuthMode.WPA3_ENTERPRISE)
        val installer = RecordingInstaller()
        val outcome = flow(FakeTransport(true), eduroamSite(), installer = installer, joined = joined)
            .connect(transitionAp, siteRegistering("wpa3-enterprise"), store.load(alice.id)!!, EnterpriseFixtures.pins(record()))
        assertEquals(true, outcome.connected)
        assertEquals(joined, outcome.joined)
        assertNull(outcome.downgrade)
        assertTrue(installer.removed.isEmpty())
    }

    @Test
    fun connect_negotiatedBelowRegistered_removesTheProfile() = runTest {
        val installer = RecordingInstaller()
        val outcome = flow(FakeTransport(true), eduroamSite(), installer = installer,
            joined = Association("96:83:c4:97:c2:3a", WiFiAuthMode.WPA2_ENTERPRISE))
            .connect(transitionAp, siteRegistering("wpa3-enterprise"), store.load(alice.id)!!, EnterpriseFixtures.pins(record()))
        assertEquals(false, outcome.connected)
        assertTrue(outcome.downgrade!!.contains("negotiated wpa2-enterprise"))
        assertEquals(listOf("eduroam-lab"), installer.removed)
    }

    @Test
    fun connect_refusedSignIn_endsWithTheReasonAndNoAssociation() = runTest {
        // Android reported an authentication failure for the pinned profile (impostor or genuine failure).
        val installer = RecordingInstaller(wait = ConnectWait.Refused("Android reported that signing in to eduroam-lab failed"))
        val outcome = flow(FakeTransport(true), eduroamSite(), installer = installer,
            joined = Association("96:83:c4:97:c2:3a", WiFiAuthMode.WPA2_ENTERPRISE))
            .connect(transitionAp, siteRegistering("wpa3-enterprise"), store.load(alice.id)!!, EnterpriseFixtures.pins(record()))
        assertEquals(false, outcome.connected)
        assertEquals("Android reported that signing in to eduroam-lab failed", outcome.refusedSignIn)
        assertNull(outcome.joined)
        assertNull(outcome.downgrade)
    }

    @Test
    fun connect_timedOut_hasNoRefusal() = runTest {
        val outcome = flow(FakeTransport(true), eduroamSite(), installer = RecordingInstaller(connects = false))
            .connect(transitionAp, siteRegistering("wpa3-enterprise"), store.load(alice.id)!!, EnterpriseFixtures.pins(record()))
        assertEquals(false, outcome.connected)
        assertNull(outcome.refusedSignIn)
    }

    @Test
    fun connect_192BitOnlyAp_isRefusedBeforeInstalling() = runTest {
        val installer = RecordingInstaller()
        val suiteB = target.copy(profile = RsnProfile.fromCapabilities("[RSN-EAP_SUITE_B_192-GCMP-256][MFPR][MFPC][ESS]"))
        val outcome = flow(FakeTransport(true), eduroamSite(), installer = installer)
            .connect(suiteB, siteRegistering("wpa3-enterprise-192"), store.load(alice.id)!!, EnterpriseFixtures.pins(record()))
        assertTrue((outcome.install as InstallOutcome.Failed).reason.contains("192-bit"))
        assertTrue(installer.installed.isEmpty())
    }

    @Test
    fun connect_refusesPinsOfAnotherFederation() = runTest {
        val installer = RecordingInstaller()
        val f = flow(FakeTransport(true), eduroamSite(), installer = installer)
        val govroamPins = EnterpriseFixtures.pins(record(federation = "govroam"))
        val thrown = runCatching { f.connect(target, EnterpriseFixtures.site("eduroam"), store.load(alice.id)!!, govroamPins) }.exceptionOrNull()
        assertTrue(thrown is CredentialsRefused)
        assertTrue(installer.installed.isEmpty())
    }
}

/** [InMemoryAccountStore], the reference for [KeystoreAccountStore]'s contract. */
class AccountStoreTest {
    @Test
    fun savingTheSameIdentityAgain_replacesThePassword() {
        val store = InMemoryAccountStore()
        val first = store.save("alice@homeuni.test", "old")
        val second = store.save("Alice@HomeUni.test ", "new")
        assertEquals(first.id, second.id)
        assertEquals(1, store.accounts().size)
        assertTrue(store.load(first.id)!!.identity.equals("alice@homeuni.test", ignoreCase = true))
    }

    @Test
    fun removingAnAccount_forgetsItAsPreferredChoice() {
        val store = InMemoryAccountStore()
        val a = store.save("alice@homeuni.test", "pw")
        store.setPreferredAccount("eduroam-lab", a.id)
        store.remove(a.id)
        assertNull(store.preferredAccount("eduroam-lab"))
        assertNull(store.load(a.id))
    }

    @Test
    fun realmIsDerivedFromTheIdentity() {
        assertEquals("homeuni.test", AccountInfo("x", "alice@HomeUni.test").realm)
        assertNull(AccountInfo("x", "alice").realm)
    }
}
