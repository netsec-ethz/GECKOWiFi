package com.thesis.geckowifi.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.thesis.geckowifi.data.local.SavedLookup
import com.thesis.geckowifi.data.model.GeoCertificate
import com.thesis.geckowifi.enterprise.SAVED_REGISTRATION_MAX_AGE
import com.thesis.geckowifi.ui.SAVED_AREA_RADIUS_METERS
import com.thesis.geckowifi.ui.VerificationViewModel
import com.thesis.geckowifi.verification.currentAt
import com.thesis.geckowifi.ui.components.DetailRow
import com.thesis.geckowifi.ui.components.SectionCard
import com.thesis.geckowifi.ui.theme.MonoFontFamily
import com.thesis.geckowifi.ui.theme.Space
import com.thesis.geckowifi.ui.timeText
import com.thesis.geckowifi.ui.viaDescription

/**
 * Everything GECKO saved: the last verified
 * map answer with where, when and over which connection it was fetched, the
 * saved login-server records, and the verdicts; and the way to delete them.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SavedDataScreen(viewModel: VerificationViewModel, onBack: () -> Unit) {
    var confirmDelete by remember { mutableStateOf(false) }
    val lookup = viewModel.savedLookup
    val records = viewModel.savedRealmAnswers
    val verdicts = viewModel.checks.count { !it.isDemo }

    Column(Modifier.fillMaxWidth()) {
        TopAppBar(
            title = { Text("Saved Data") },
            navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back") } }
        )
        Column(
            Modifier.verticalScroll(rememberScrollState()).padding(horizontal = Space.lg).padding(bottom = Space.xxl),
            verticalArrangement = Arrangement.spacedBy(Space.lg)
        ) {
            Text(
                "The registrations are only used within ${SAVED_AREA_RADIUS_METERS} m of where they " +
                    "were fetched, and for ${SAVED_REGISTRATION_MAX_AGE.toHours()} hours after GECKO last saw the map " +
                    "unchanged. While the app is open, GECKO looks the place up again when you move away, when " +
                    "the map changes, and when you join a network or get internet back.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            SectionCard("GeoCertificates") {
                if (lookup == null) {
                    Text("Nothing saved yet. GECKO saves the registrations around you whenever it can reach the map server.",
                        style = MaterialTheme.typography.bodyMedium)
                } else {
                    LookupSummary(lookup, viewModel.savedLookupDistanceMeters(), viewModel.savedLookupAppliesHere())
                    lookup.certificates.sortedBy { it.wifi.ssid.orEmpty().lowercase() }.forEach {
                        HorizontalDivider(Modifier.padding(vertical = Space.sm), color = MaterialTheme.colorScheme.outlineVariant)
                        CertificateEntry(it)
                    }
                }
            }

            SectionCard("Login server records") {
                if (records.isEmpty()) {
                    Text("None saved. GECKO fetches your accounts' records from the map when you add an account, " +
                        "and during onboarding.",
                        style = MaterialTheme.typography.bodyMedium)
                }
                records.forEach {
                    val federations = if (it.federations.isEmpty()) "no record in the map" else it.federations.joinToString()
                    DetailRow("${it.realm} ($federations)", "${timeText(it.fetchedAt)}${it.via?.let { v -> ", $v" }.orEmpty()}", mono = false)
                }
            }

            SectionCard("Verdicts") {
                Text(
                    if (verdicts == 0) "No verdicts saved." else "$verdicts verdicts, listed in History. Each one's details say where its data came from.",
                    style = MaterialTheme.typography.bodyMedium
                )
            }

            Button(
                onClick = { confirmDelete = true },
                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error, contentColor = MaterialTheme.colorScheme.onError),
                modifier = Modifier.heightIn(min = 48.dp)
            ) { Text("Delete saved data") }
        }
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("Delete Data?") },
            text = {
                Text("GECKO forgets the saved GeoCertificates, login server records, verdicts and History and asks the map server again next time.")
            },
            confirmButton = {
                Button(
                    onClick = { viewModel.clearSavedData(); confirmDelete = false },
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error, contentColor = MaterialTheme.colorScheme.onError)
                ) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Cancel") } }
        )
    }
}

/**
 * Where, when and how the saved answer was fetched, and whether it is used
 * where the device is now. [distanceMeters] and [appliesHere] are null
 * while there is no location fix.
 */
@Composable
private fun LookupSummary(lookup: SavedLookup, distanceMeters: Double?, appliesHere: Boolean?) {
    val ageMinutes = (System.currentTimeMillis() - lookup.fetchedAt) / 60_000
    // Valid counts from when it was last known current: fetched, or confirmed unchanged since.
    val leftMinutes = SAVED_REGISTRATION_MAX_AGE.toMinutes() - (System.currentTimeMillis() - lookup.currentAt) / 60_000
    DetailRow("Fetched", "${timeText(lookup.fetchedAt)} (${age(ageMinutes)} ago)", mono = false)
    lookup.confirmedAt?.let { DetailRow("Map unchanged at", timeText(it), mono = false) }
    DetailRow("Over", lookup.viaDescription(), mono = false)
    DetailRow("Around", "%.5f, %.5f, within %d m".format(lookup.lat, lookup.lng, lookup.radiusMeters))
    lookup.mapHeadMillis?.let { DetailRow("Map signed", timeText(it), mono = false) }
    DetailRow("Valid for", if (leftMinutes > 0) "${age(leftMinutes)} more" else "No longer, too old", mono = false)
    DetailRow(
        "Used here",
        when {
            appliesHere == null || distanceMeters == null -> "Not known yet: GECKO has no location"
            appliesHere -> "Yes, you're ${distance(distanceMeters)} from where it was fetched"
            leftMinutes <= 0 -> "No, too old"
            else -> "No, you're ${distance(distanceMeters)} from where it was fetched. GECKO uses it again if you come back, " +
                "and replaces it the next time it reaches the map server"
        },
        mono = false
    )
}

private fun distance(meters: Double): String =
    if (meters < 1000) "${meters.toInt()} m" else "%.1f km".format(meters / 1000)

@Composable
private fun CertificateEntry(cert: GeoCertificate) {
    val enterprise = cert.wifi.enterprise
    val kind = when {
        enterprise == null -> cert.wifi.authModeNames.joinToString().ifEmpty { "network" }
        enterprise.isFederated -> "enterprise, ${enterprise.federation}"
        else -> "enterprise, own accounts"
    }
    Column(Modifier.padding(vertical = Space.xs)) {
        Text(cert.wifi.ssid ?: "(no SSID)", style = MaterialTheme.typography.bodyLarge)
        Text(
            listOfNotNull(kind, cert.subject?.name?.let { "by $it" }).joinToString(", "),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            "${cert.certificateId}, valid until ${cert.notValidAfter.substringBefore('T')}",
            fontFamily = MonoFontFamily,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

private fun age(minutes: Long): String = when {
    minutes < 1 -> "less than a minute"
    minutes < 60 -> "$minutes min"
    else -> "${minutes / 60} h ${minutes % 60} min"
}
