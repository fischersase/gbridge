package dev.gbridge.companion

import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import java.nio.charset.StandardCharsets

/**
 * Persists user consent for the Google Play Prominent Disclosure gating desktop single-window
 * display & pointer/keyboard forwarding on the paired phone.
 */
object ProminentDisclosureStore {
    private const val VAULT_KEY = "play_prominent_disclosure_v1"
    private const val ACCEPTED_VALUE = "accepted_v1"

    fun isAccepted(vault: SecretVault): Boolean {
        val raw = vault.getBytes(VAULT_KEY) ?: return false
        return String(raw, StandardCharsets.UTF_8) == ACCEPTED_VALUE
    }

    fun setAccepted(
        vault: SecretVault,
        accepted: Boolean,
    ) {
        if (accepted) {
            vault.putBytes(VAULT_KEY, ACCEPTED_VALUE.toByteArray(StandardCharsets.UTF_8))
        } else {
            vault.delete(VAULT_KEY)
        }
    }
}

/**
 * Mandatory Google Play Store Prominent Disclosure dialog shown before opening Android
 * Accessibility settings.
 */
@Composable
fun ProminentDisclosureDialog(
    onAccept: () -> Unit,
    onDecline: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDecline,
        title = {
            Text(
                text = stringResource(id = R.string.disclosure_title),
                style = MaterialTheme.typography.titleLarge,
            )
        },
        text = {
            Text(
                text = stringResource(id = R.string.disclosure_body),
                style = MaterialTheme.typography.bodyMedium,
            )
        },
        confirmButton = {
            Button(onClick = onAccept) {
                Text(text = stringResource(id = R.string.disclosure_accept_button))
            }
        },
        dismissButton = {
            OutlinedButton(onClick = onDecline) {
                Text(text = stringResource(id = R.string.disclosure_decline_button))
            }
        },
    )
}
