package com.thesis.geckowifi.ui.home

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.GppBad
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import com.thesis.geckowifi.data.model.PortalDomainRole
import com.thesis.geckowifi.data.model.WiFiAuthMode
import com.thesis.geckowifi.network.ScannedNetwork
import com.thesis.geckowifi.network.floor
import com.thesis.geckowifi.ui.CheckDetail
import com.thesis.geckowifi.ui.components.DetailRow
import com.thesis.geckowifi.ui.components.SectionCard
import com.thesis.geckowifi.ui.components.VerdictBadge
import com.thesis.geckowifi.ui.theme.Space
import com.thesis.geckowifi.ui.timeText
import com.thesis.geckowifi.ui.verdict.Tone
import com.thesis.geckowifi.ui.verdict.verdict
import com.thesis.geckowifi.verification.AdvertisedMatch

/** Plain-language name of a security type, as Android's own settings word it. */
fun WiFiAuthMode.displayName(): String = when (this) {
    WiFiAuthMode.OPEN -> "Open"
    WiFiAuthMode.OWE -> "Enhanced Open"
    WiFiAuthMode.WEP -> "WEP"
    WiFiAuthMode.WPA2_PERSONAL -> "WPA2-Personal"
    WiFiAuthMode.WPA3_PERSONAL -> "WPA3-Personal"
    WiFiAuthMode.WPA2_ENTERPRISE -> "WPA2-Enterprise"
    WiFiAuthMode.WPA3_ENTERPRISE -> "WPA3-Enterprise"
    WiFiAuthMode.WPA3_ENTERPRISE_192 -> "WPA3-Enterprise 192-bit"
}

/** Registered wire names in plain language; a name this app doesn't know is shown as registered. */
fun List<String>.securityNames(): String =
    joinToString(" or ") { wire -> WiFiAuthMode.fromWire(wire)?.displayName() ?: wire }

fun Set<WiFiAuthMode>.securityNames(): String =
    if (isEmpty()) "unrecognised" else sortedBy { it.ordinal }.joinToString(" and ") { it.displayName() }

/**
 * What GECKO knows about a network, from the scan and the map answer, before
 * (or apart from) connecting: its access points ([accessPoints]) and, if it is
 * registered here ([match] not null), the registration. Opened two ways:
 * - the info button of any row in the list (lab mode: of any access point);
 * - tapping a row whose advertised security type contradicts its registration
 *   ([AdvertisedMatch.Mismatch], e.g. an open twin of a WPA2 network): the
 *   sheet then replaces connecting, and the safe action leads.
 *
 * The verdict at the top is about the registration only, so it is "Registered"
 * unless the security type contradicts it; [AdvertisedMatch.Undecided] (old or
 * unsupported registrations, a shared SSID) says why nothing can be compared.
 * What GECKO found when it last checked the network ([latest]) is shown apart
 * from that, with its details. Never claims verification by itself.
 *
 * [onConnectAnyway] is offered only for an open mismatching network, which the
 * app can join for a full check; it is deliberately the quiet action.
 * [savedAt] is set when the list shows the saved answer (map server unreachable, D26).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RegistrationSheet(
    network: ScannedNetwork.Real,
    accessPoints: List<ScannedNetwork.Real>,
    match: AdvertisedMatch?,
    onDismiss: () -> Unit,
    onConnectAnyway: (() -> Unit)?,
    latest: CheckDetail? = null,
    onOpenCheck: (String) -> Unit = {},
    savedAt: Long? = null
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val mismatch = match as? AdvertisedMatch.Mismatch
    val certs = match?.certificates.orEmpty()
    val operators = certs.mapNotNull { it.subject?.name }.distinct()
    val operator = operators.singleOrNull()
    val enterprise = certs.firstNotNullOfOrNull { it.wifi.enterprise }
    val servers = enterprise?.aaa.orEmpty().flatMap { it.servers }.flatMap { it.names }.distinct()
    val realms = enterprise?.aaa.orEmpty().flatMap { it.realms }.distinct()
    val registeredModes = certs.flatMap { it.wifi.authModeNames }.distinct()
    val loginPages = certs.flatMap { it.primaryDomains() }.map { it.name }.distinct()
    val otherPages = certs.flatMap { it.portalDomains() }.filter { it.role != PortalDomainRole.PRIMARY }
        .map { "${it.name} (${it.roleLabel})" }.distinct()
    val validUntil = certs.minOfOrNull { it.notValidAfter }?.substringBefore('T')

    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState) {
        Column(
            Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = Space.lg)
                .padding(bottom = Space.lg)
                .navigationBarsPadding(),
            verticalArrangement = Arrangement.spacedBy(Space.md)
        ) {
            Text(network.ssid, style = MaterialTheme.typography.headlineSmall, modifier = Modifier.semantics { heading() })
            when {
                mismatch != null -> VerdictBadge(Tone.DANGER, "Doesn't match its registration", Icons.Outlined.GppBad)
                match != null -> VerdictBadge(Tone.NEUTRAL, "Registered", Icons.Outlined.Shield)
            }

            Text(
                when {
                    match == null ->
                        "GECKO knows of no registration for ${network.ssid} here, so it can only show what the network advertises."
                    mismatch != null ->
                        "${network.ssid} is registered here as ${mismatch.registered.securityNames()}, but this network is " +
                            "${mismatch.advertised.securityNames()}. The real network doesn't look like this, so someone may be imitating it. Don't connect."
                    match is AdvertisedMatch.Undecided ->
                        "${network.ssid} is registered here, but GECKO can't compare this network with the registration: ${match.reason}."
                    enterprise != null ->
                        "${operator ?: "An operator"} registered ${network.ssid} here, and this network uses the registered security type. " +
                            "A fake network can look the same from outside, so when you connect, GECKO first confirms the login server; " +
                            "your password only goes to a server it has verified."
                    loginPages.isNotEmpty() ->
                        "${operator ?: "An operator"} registered ${network.ssid} here with its login page, and this network uses the registered " +
                            "security type. A fake network can copy both, so when you connect, GECKO follows the login page and checks it is the registered one."
                    else ->
                        "${operator ?: "An operator"} registered ${network.ssid} here, and this network uses the registered security type. " +
                            "The registration lists nothing else GECKO could check, such as a login page."
                },
                style = MaterialTheme.typography.bodyLarge
            )

            // Per access point; transition and mixed setups show up here (each AP is judged on its own).
            SectionCard(if (accessPoints.size == 1) "Access point" else "Access points") {
                accessPoints.forEach { ap ->
                    DetailRow(
                        ap.bssid ?: "Unknown",
                        listOfNotNull(
                            listOfNotNull(ap.channel?.let { "ch $it" }, ap.band, ap.rssi.takeIf { it != Int.MIN_VALUE }?.let { "$it dBm" })
                                .joinToString(" · ").ifEmpty { null },
                            ap.authModes.securityNames(),
                            if (ap.profile.mfpr) "PMF required" else if (ap.profile.mfpc) "PMF optional" else null
                        ).joinToString("\n")
                    )
                }
                if (accessPoints.map { it.authModes.floor }.distinct().size > 1) {
                    Text(
                        "These access points don't all offer the same security. GECKO judges each one on its own.",
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(top = Space.sm)
                    )
                }
            }

            if (match != null) SectionCard("Registration") {
                if (operators.isNotEmpty()) DetailRow("Registered by", operators.joinToString("\n"), mono = false)
                if (certs.size > 1) DetailRow("Registrations", "${certs.size}", mono = false)
                DetailRow("Registered security", registeredModes.securityNames().ifEmpty { "Not specified" }, mono = false)
                if (loginPages.isNotEmpty()) DetailRow("Login page", loginPages.joinToString("\n"))
                if (otherPages.isNotEmpty()) DetailRow("Other pages", otherPages.joinToString("\n"))
                if (servers.isNotEmpty()) DetailRow("Login server", servers.joinToString("\n"))
                if (realms.isNotEmpty()) DetailRow("For accounts", realms.joinToString("\n") { "@$it" })
                enterprise?.federation?.takeIf { it.isNotBlank() }?.let { DetailRow("Roaming", it, mono = false) }
                validUntil?.let { DetailRow("Valid until", it, mono = false) }
                DetailRow(
                    "Data from",
                    savedAt?.let { "Saved answer from ${timeText(it)} (map server not reachable)" } ?: "Map server, live",
                    mono = false
                )
            }

            // What GECKO found when it last checked this network: apart from the registration, with its details.
            latest?.let { check ->
                val v = check.verdict()
                SectionCard("Last check") {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.sm)) {
                        VerdictBadge(v.tone, v.label, v.icon)
                        Text(timeText(check.result.timestamp), style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Text(v.title, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(top = Space.sm))
                    TextButton(onClick = { onOpenCheck(check.id) }, modifier = Modifier.padding(top = Space.xs)) { Text("Details") }
                }
            }

            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(Space.sm, Alignment.End)) {
                if (mismatch != null && onConnectAnyway != null) {
                    TextButton(onClick = onConnectAnyway) { Text("Connect anyway and check") }
                }
                Button(onClick = onDismiss) { Text(if (mismatch != null) "Don't connect" else "Done") }
            }
        }
    }
}
