package com.thesis.geckowifi.network

import android.net.wifi.WifiInfo
import com.thesis.geckowifi.data.model.WiFiAuthMode

/**
 * The device's connection as negotiated after association: which access point
 * it actually joined and in which mode. The only authenticated security signal:
 * beacons are claims, the GeoCert is the expectation. Either field is null when
 * the platform doesn't say.
 */
data class Association(val bssid: String?, val mode: WiFiAuthMode?)

/** Reads the current [Association]; on Android from `WifiInfo` ([WifiInfoAssociation]). */
interface AssociationSource {
    suspend fun current(): Association?
}

/** Whether [negotiated] is no weaker than a [registered] mode of its kind. Nothing registered (v2 certificates): nothing to compare. */
fun negotiatedFits(registered: Set<WiFiAuthMode>, negotiated: WiFiAuthMode): Boolean =
    registered.isEmpty() || registered.any { it.family == negotiated.family && negotiated >= it }

/**
 * `WifiInfo.getCurrentSecurityType()` (API 31+) as a mode. Android doesn't report
 * negotiated PMF, so plain `SECURITY_TYPE_EAP` counts as WPA3-Enterprise when the
 * joined access point requires PMF ([apRequiresPmf], its MFPR bit): it can't have
 * been negotiated without. That is the AKM 1 + MFPR case Android lists as EAP.
 */
fun modeFromWifiInfo(securityType: Int, apRequiresPmf: Boolean): WiFiAuthMode? = when (securityType) {
    WifiInfo.SECURITY_TYPE_OPEN -> WiFiAuthMode.OPEN
    WifiInfo.SECURITY_TYPE_WEP -> WiFiAuthMode.WEP
    WifiInfo.SECURITY_TYPE_PSK -> WiFiAuthMode.WPA2_PERSONAL
    WifiInfo.SECURITY_TYPE_SAE -> WiFiAuthMode.WPA3_PERSONAL
    WifiInfo.SECURITY_TYPE_OWE -> WiFiAuthMode.OWE
    WifiInfo.SECURITY_TYPE_EAP -> if (apRequiresPmf) WiFiAuthMode.WPA3_ENTERPRISE else WiFiAuthMode.WPA2_ENTERPRISE
    WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE -> WiFiAuthMode.WPA3_ENTERPRISE
    WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE_192_BIT -> WiFiAuthMode.WPA3_ENTERPRISE_192
    else -> null
}

