package com.thesis.geckowifi.enterprise

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.thesis.geckowifi.R
import kotlinx.coroutines.runBlocking
import android.os.Build
import com.thesis.geckowifi.data.model.AAADomain
import com.thesis.geckowifi.data.model.AuthServer
import com.thesis.geckowifi.data.model.EAPMethodSpec
import com.thesis.geckowifi.data.model.EnterpriseIdentity
import com.thesis.geckowifi.data.model.GeoCertificate
import com.thesis.geckowifi.data.model.WiFiIdentity
import com.thesis.geckowifi.verification.ObservedAuthServer
import java.util.Base64
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * On a real device: does Android (here One UI) accept the pinned profile the
 * app builds (CA certificate + domain_suffix_match + anonymous identity,
 * WPA2-Enterprise suggestion)? Uses an SSID nobody broadcasts and removes the
 * suggestion again.
 *
 *   ./gradlew :app:connectedDeviceDebugAndroidTest
 */
@RunWith(AndroidJUnit4::class)
class SuggestionProfileInstallerTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val ssid = "gecko-instrumented-test"

    private fun pins(): AuthenticatedEapPins {
        val ca = context.resources.openRawResource(R.raw.gecko_onboarding_ca).use {
            CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
        }
        // The installer doesn't care where the pins came from; a site registration is the simplest source.
        val cert = GeoCertificate(
            schemaVersion = 3, certificateId = "instrumented-test",
            wifi = WiFiIdentity(ssid = ssid, authModeNames = listOf("wpa2-enterprise"),
                enterprise = EnterpriseIdentity("eduroam", listOf(AAADomain(
                    realms = listOf("homeuni.test"),
                    eapMethods = listOf(EAPMethodSpec("peap", listOf("mschapv2"))),
                    servers = listOf(AuthServer(
                        names = listOf("radius.homeuni.test"),
                        caSPKIHashes = listOf(ObservedAuthServer.spkiSha256(ca)),
                        caCertificates = listOf(Base64.getEncoder().encodeToString(ca.encoded))
                    ))
                )))),
            notValidAfter = "2099-01-01T00:00:00Z"
        )
        return (AuthenticatedEapPins.fromSiteCertificate(cert, "homeuni.test") as PinResult.Ok).pins
    }

    @Test
    fun androidAcceptsThePinnedSuggestion() = runBlocking {
        val installer = SuggestionProfileInstaller(context)
        try {
            val outcome = EnterpriseProfileBuilder.install(
                pins(), EnterpriseAccount("test", "alice@homeuni.test", "not-a-real-password"), TargetNetwork(ssid, federation = "eduroam"), installer
            )
            assertTrue("install outcome: $outcome", outcome is InstallOutcome.Installed)
        } finally {
            installer.remove(ssid)
        }
    }

    /** The profile can be forgotten after an app restart: a new installer (new process state) still lists it. */
    @Test
    fun installedProfileIsListedAcrossInstancesAndGoneAfterRemove() = runBlocking {
        val installer = SuggestionProfileInstaller(context)
        try {
            EnterpriseProfileBuilder.install(
                pins(), EnterpriseAccount("test", "alice@homeuni.test", "not-a-real-password"), TargetNetwork(ssid, federation = "eduroam"), installer
            )
            assertTrue(ssid in installer.installedSsids())
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) assertTrue(ssid in SuggestionProfileInstaller(context).installedSsids())
            SuggestionProfileInstaller(context).remove(ssid)
            assertFalse(ssid in installer.installedSsids())
        } finally {
            installer.remove(ssid)
        }
    }
}
