package dev.gbridge.companion

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.pm.PackageManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import android.graphics.Color as AndroidColor

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(AndroidColor.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(AndroidColor.TRANSPARENT),
        )
        super.onCreate(savedInstanceState)
        val startupResult = runCatching { LanBridgeRuntime.ensureStarted(applicationContext) }
        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    var dispatcher by remember { mutableStateOf(startupResult.getOrNull()) }
                    var startupError by remember {
                        mutableStateOf(startupResult.exceptionOrNull()?.message)
                    }
                    val activeDispatcher = dispatcher
                    if (activeDispatcher != null) {
                        ZeroSettingsPixelScreen(bridgeDispatcher = activeDispatcher)
                    } else {
                        Column(
                            modifier =
                                Modifier
                                    .fillMaxSize()
                                    .safeDrawingPadding()
                                    .padding(24.dp),
                            verticalArrangement = Arrangement.spacedBy(16.dp),
                        ) {
                            Text(
                                text = stringResource(id = R.string.app_name),
                                style = MaterialTheme.typography.headlineMedium,
                            )
                            Text(
                                text = startupError ?: "Initialization failed.",
                                style = MaterialTheme.typography.bodyMedium,
                            )
                            Button(
                                onClick = {
                                    runCatching { LanBridgeRuntime.ensureStarted(applicationContext) }
                                        .onSuccess {
                                            dispatcher = it
                                            startupError = null
                                        }.onFailure { startupError = it.message }
                                },
                            ) {
                                Text(text = "Retry")
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            LanBridgeRuntime.refreshClipboardFromForeground()
        }
    }
}

@Composable
private fun ZeroSettingsPixelScreen(bridgeDispatcher: LanBridgeDispatcher) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val vault = remember { AndroidKeystoreVault(context.applicationContext) }
    val modelName = remember { LanBridgeRuntime.friendlyDeviceModelName() }

    var pendingReq by remember { mutableStateOf(bridgeDispatcher.currentPendingEnrollment()) }
    var pairedNames by remember { mutableStateOf(bridgeDispatcher.pairedClientNames()) }
    var googleEmail by remember { mutableStateOf(bridgeDispatcher.googleAccountEmail()) }
    var signingInGoogle by remember { mutableStateOf(false) }
    var googleError by remember { mutableStateOf<String?>(null) }

    var disclosureAccepted by remember {
        mutableStateOf(ProminentDisclosureStore.isAccepted(vault))
    }
    var accessibilityEnabled by remember {
        mutableStateOf(CompanionControlAccessibilityService.isServiceBound())
    }
    var accessibilityListedInSettings by remember {
        mutableStateOf(CompanionControlAccessibilityService.isServiceListedInSettings(context))
    }
    var bindGraceCompleted by remember { mutableStateOf(false) }
    var showDisclosureDialog by remember { mutableStateOf(false) }

    var storageGranted by remember {
        mutableStateOf(SafStorageRegistry.isAnyStorageConfigured(context, vault))
    }
    var batteryExempt by remember {
        mutableStateOf(BatteryOptimizationHelper.isIgnoringBatteryOptimizations(context))
    }
    var prefer60Hz by remember {
        mutableStateOf(HighHzTurboProjectionController.isPreferred60Hz(vault))
    }
    var turbo60HzActive by remember {
        mutableStateOf(HighHzTurboProjectionController.isTurboReady())
    }
    var pcAudioPermGranted by remember {
        mutableStateOf(LanAudioCaptureController.isRecordAudioGranted(context))
    }
    var pendingTurboAfterAudioPerm by remember { mutableStateOf(false) }
    var autoPromptedTurboThisSession by rememberSaveable { mutableStateOf(false) }
    val isSideloadedApk = remember { CompanionControlAccessibilityService.isSideloadedInstall(context) }
    var showManualPairing by remember { mutableStateOf(false) }
    var showReauthPanel by remember { mutableStateOf(false) }
    var reauthNotice by remember { mutableStateOf<String?>(null) }
    var copiedBanner by remember { mutableStateOf(false) }

    var privacyConsent by remember { mutableStateOf(PrivacyAndTelemetryManager.loadConsent(vault)) }
    var draftLegalAccepted by remember { mutableStateOf(privacyConsent.legalAccepted) }
    var draftAnalyticsOptIn by remember { mutableStateOf(privacyConsent.analyticsOptIn) }
    var showLegalDialog by remember { mutableStateOf(false) }
    var showFeedbackDialog by remember { mutableStateOf(false) }
    var feedbackToast by remember { mutableStateOf<String?>(null) }
    var diagnosticsErasedNotice by remember { mutableStateOf(false) }
    var availableUpdate by remember { mutableStateOf<AndroidUpdateInfo?>(null) }
    var updateInstalling by remember { mutableStateOf(false) }
    var updateProgressPct by remember { mutableStateOf(0) }
    var updateStatusText by remember { mutableStateOf<String?>(null) }

    val notifLauncher =
        rememberLauncherForActivityResult(
            contract = ActivityResultContracts.RequestPermission(),
        ) {
            CompanionForegroundService.start(context, bridgeDispatcher.phoneDeviceId)
        }

    val safFolderLauncher =
        rememberLauncherForActivityResult(
            contract = ActivityResultContracts.OpenDocumentTree(),
        ) { treeUri ->
            if (treeUri != null) {
                SafStorageRegistry.persistSelectedTreeUri(context, vault, treeUri)
                storageGranted = SafStorageRegistry.isAnyStorageConfigured(context, vault)
            }
        }

    val turboConsentLauncher =
        rememberLauncherForActivityResult(
            contract = ActivityResultContracts.StartActivityForResult(),
        ) { res ->
            val data = res.data
            if (res.resultCode == android.app.Activity.RESULT_OK && data != null) {
                TurboProjectionForegroundService.startWithConsent(context, res.resultCode, data)
                scope.launch {
                    delay(350L)
                    turbo60HzActive = HighHzTurboProjectionController.isTurboReady()
                }
            }
        }

    val audioPermLauncher =
        rememberLauncherForActivityResult(
            contract = ActivityResultContracts.RequestPermission(),
        ) { granted ->
            pcAudioPermGranted = granted
            if (pendingTurboAfterAudioPerm) {
                pendingTurboAfterAudioPerm = false
                if (!HighHzTurboProjectionController.isTurboReady()) {
                    HighHzTurboProjectionController.createConsentIntent(context)?.let { intent ->
                        runCatching { turboConsentLauncher.launch(intent) }
                    }
                }
            }
        }

    val requestTurboWithPcAudio = {
        if (!LanAudioCaptureController.isRecordAudioGranted(context)) {
            pendingTurboAfterAudioPerm = true
            runCatching { audioPermLauncher.launch(Manifest.permission.RECORD_AUDIO) }
        } else if (!HighHzTurboProjectionController.isTurboReady()) {
            HighHzTurboProjectionController.createConsentIntent(context)?.let { intent ->
                runCatching { turboConsentLauncher.launch(intent) }
            }
        }
    }

    LaunchedEffect(bridgeDispatcher) {
        scope.launch {
            PrivacyAndTelemetryManager.trackEventAsync(vault, "android_app_opened")
        }
        scope.launch {
            runCatching { AppUpdateManager.checkForUpdate(vault) }.getOrNull()?.let { found ->
                availableUpdate = found
            }
        }
        val granted =
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
        if (granted) {
            CompanionForegroundService.start(context, bridgeDispatcher.phoneDeviceId)
        } else {
            runCatching { notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS) }
        }

        var pollTick = 0
        while (true) {
            pendingReq = bridgeDispatcher.currentPendingEnrollment()
            pairedNames = bridgeDispatcher.pairedClientNames()
            googleEmail = bridgeDispatcher.googleAccountEmail()
            disclosureAccepted = ProminentDisclosureStore.isAccepted(vault)
            accessibilityEnabled = CompanionControlAccessibilityService.isServiceBound()
            accessibilityListedInSettings =
                CompanionControlAccessibilityService.isServiceListedInSettings(context)
            if (pollTick >= 1 || accessibilityEnabled) {
                bindGraceCompleted = true
            }
            pollTick += 1
            storageGranted = SafStorageRegistry.isAnyStorageConfigured(context, vault)
            batteryExempt = BatteryOptimizationHelper.isIgnoringBatteryOptimizations(context)
            prefer60Hz = HighHzTurboProjectionController.isPreferred60Hz(vault)
            turbo60HzActive = HighHzTurboProjectionController.isTurboReady()
            pcAudioPermGranted = LanAudioCaptureController.isRecordAudioGranted(context)
            if (prefer60Hz &&
                disclosureAccepted &&
                accessibilityEnabled &&
                !turbo60HzActive &&
                !autoPromptedTurboThisSession
            ) {
                autoPromptedTurboThisSession = true
                requestTurboWithPcAudio()
            }
            delay(850L)
        }
    }

    if (showDisclosureDialog) {
        ProminentDisclosureDialog(
            onAccept = {
                ProminentDisclosureStore.setAccepted(vault, true)
                disclosureAccepted = true
                showDisclosureDialog = false
                runCatching {
                    context.startActivity(
                        CompanionControlAccessibilityService.createAccessibilitySettingsIntent(),
                    )
                }
            },
            onDecline = {
                showDisclosureDialog = false
            },
        )
    }

    if (showLegalDialog) {
        AndroidPrivacyLegalDialog(onDismiss = { showLegalDialog = false })
    }

    val pendingUpdate = availableUpdate
    if (pendingUpdate != null) {
        AlertDialog(
            onDismissRequest = {
                if (!updateInstalling) {
                    availableUpdate = null
                    updateStatusText = null
                }
            },
            title = { Text(text = "New gbridge version available") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "Installed: v${pendingUpdate.currentVersion} → New: v${pendingUpdate.latestVersion}",
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    if (pendingUpdate.notes.isNotBlank()) {
                        Text(
                            text = pendingUpdate.notes.take(800),
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    if (updateInstalling || !updateStatusText.isNullOrBlank()) {
                        LinearProgressIndicator(
                            progress = { (updateProgressPct.coerceIn(0, 100)) / 100f },
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Text(
                            text = updateStatusText ?: "Downloading…",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = !updateInstalling,
                    onClick = {
                        updateInstalling = true
                        updateProgressPct = 0
                        updateStatusText = "Starting download from GitHub Releases…"
                        scope.launch {
                            val res =
                                AppUpdateManager.downloadVerifyAndLaunchInstaller(
                                    context = context,
                                    info = pendingUpdate,
                                    onProgress = { pct, stage ->
                                        updateProgressPct = pct
                                        updateStatusText = stage
                                    },
                                )
                            updateInstalling = false
                            if (res.isSuccess) {
                                availableUpdate = null
                                updateStatusText = null
                            } else {
                                updateStatusText = res.exceptionOrNull()?.message ?: "Update failed."
                            }
                        }
                    },
                ) {
                    Text(text = "Download & install")
                }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(
                        enabled = !updateInstalling,
                        onClick = {
                            AppUpdateManager.saveSkippedVersion(vault, pendingUpdate.latestVersion)
                            availableUpdate = null
                            updateStatusText = null
                        },
                    ) {
                        Text(text = "Skip")
                    }
                    TextButton(
                        enabled = !updateInstalling,
                        onClick = {
                            availableUpdate = null
                            updateStatusText = null
                        },
                    ) {
                        Text(text = "Later")
                    }
                }
            },
        )
    }

    if (showFeedbackDialog) {
        val sentMsg = stringResource(id = R.string.feedback_sent_toast)
        AndroidFeedbackDialog(
            vault = vault,
            deviceId = bridgeDispatcher.phoneDeviceId,
            reporterEmail = googleEmail,
            pairedCount = pairedNames.size,
            turbo60HzActive = turbo60HzActive,
            onSubmitted = {
                showFeedbackDialog = false
                feedbackToast = sentMsg
            },
            onDismiss = { showFeedbackDialog = false },
        )
    }

    val consentWarningText = stringResource(id = R.string.consent_required_warning)
    val launchGoogleSignIn: () -> Unit = {
        if (!privacyConsent.legalAccepted && !draftLegalAccepted) {
            googleError = consentWarningText
        } else {
            if (!privacyConsent.legalAccepted) {
                privacyConsent =
                    PrivacyAndTelemetryManager.updateConsent(
                        vault = vault,
                        legalAccepted = true,
                        analyticsOptIn = draftAnalyticsOptIn,
                    )
            }
            googleError = null
            signingInGoogle = true
            scope.launch {
                val res =
                    AndroidGoogleCredentialSignIn.signInWithBottomSheet(
                        activityContext = context,
                        vault = vault,
                        bridgeDispatcher = bridgeDispatcher,
                    )
                signingInGoogle = false
                res
                    .onSuccess { verified ->
                        googleEmail = verified.email
                        googleError = null
                        scope.launch {
                            PrivacyAndTelemetryManager.trackEventAsync(vault, "google_signin_completed")
                        }
                    }.onFailure { err ->
                        val msg = err.message.orEmpty()
                        if (!msg.contains("canceled", ignoreCase = true) &&
                            !msg.contains("cancelled", ignoreCase = true)
                        ) {
                            googleError = msg.ifBlank { "Google sign-in failed." }
                        }
                    }
            }
        }
    }

    Column(
        modifier =
            Modifier
                .fillMaxSize()
                .safeDrawingPadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.Bottom,
            ) {
                Text(
                    text = stringResource(id = R.string.app_name),
                    style = MaterialTheme.typography.headlineMedium,
                )
                Text(
                    text = "v${BuildConfig.VERSION_NAME}",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(bottom = 4.dp),
                )
            }
            OutlinedButton(
                onClick = {
                    showFeedbackDialog = true
                    scope.launch {
                        PrivacyAndTelemetryManager.trackEventAsync(vault, "feedback_opened")
                    }
                },
            ) {
                Text(text = stringResource(id = R.string.feedback_header_button), maxLines = 1)
            }
        }

        val toastMsg = feedbackToast
        if (!toastMsg.isNullOrBlank()) {
            Text(
                text = toastMsg,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.primary,
            )
        }

        if (!privacyConsent.legalAccepted) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(16.dp),
                ) {
                    Text(
                        text = stringResource(id = R.string.consent_card_title),
                        style = MaterialTheme.typography.titleLarge,
                    )
                    Text(
                        text = stringResource(id = R.string.consent_card_subtitle),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )

                    Row(
                        modifier =
                            Modifier
                                .fillMaxWidth()
                                .clickable {
                                    draftLegalAccepted = !draftLegalAccepted
                                    if (draftLegalAccepted) googleError = null
                                }.padding(vertical = 4.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Checkbox(
                            checked = draftLegalAccepted,
                            onCheckedChange = { checked ->
                                draftLegalAccepted = checked
                                if (checked) googleError = null
                            },
                        )
                        Text(
                            text = stringResource(id = R.string.consent_legal_checkbox),
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.weight(1f).padding(start = 8.dp, top = 10.dp),
                        )
                    }

                    Row(
                        modifier =
                            Modifier
                                .fillMaxWidth()
                                .clickable { draftAnalyticsOptIn = !draftAnalyticsOptIn }
                                .padding(vertical = 4.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Checkbox(
                            checked = draftAnalyticsOptIn,
                            onCheckedChange = { draftAnalyticsOptIn = it },
                        )
                        Text(
                            text = stringResource(id = R.string.consent_analytics_checkbox),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.weight(1f).padding(start = 8.dp, top = 10.dp),
                        )
                    }

                    OutlinedButton(
                        onClick = { showLegalDialog = true },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(text = stringResource(id = R.string.consent_read_policy_button))
                    }

                    Button(
                        enabled = draftLegalAccepted,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = {
                            privacyConsent =
                                PrivacyAndTelemetryManager.updateConsent(
                                    vault = vault,
                                    legalAccepted = true,
                                    analyticsOptIn = draftAnalyticsOptIn,
                                )
                            if (privacyConsent.analyticsOptIn) {
                                scope.launch {
                                    PrivacyAndTelemetryManager.trackEventAsync(
                                        vault = vault,
                                        eventName = "consent_updated",
                                        modeTag = "opt_in",
                                    )
                                }
                            }
                        },
                    ) {
                        Text(text = stringResource(id = R.string.consent_confirm_button))
                    }
                }
            }
            return@Column
        }

        val req = pendingReq
        if (req != null) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors =
                    CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.primaryContainer,
                    ),
            ) {
                Column(
                    modifier = Modifier.padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = stringResource(id = R.string.approval_title, req.clientName),
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        text = stringResource(id = R.string.approval_code_label, req.shieldCode),
                        style = MaterialTheme.typography.headlineSmall,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Button(
                            modifier = Modifier.weight(1f),
                            onClick = {
                                if (bridgeDispatcher.approvePendingEnrollment(
                                        expectedClientPubHex = req.clientEd25519PubHex,
                                        expectedShieldCode = req.shieldCode,
                                    )
                                ) {
                                    pendingReq = null
                                    pairedNames = bridgeDispatcher.pairedClientNames()
                                    LanBridgeRuntime.refreshAppsAsync(context)
                                }
                            },
                        ) {
                            Text(text = stringResource(id = R.string.approval_allow_button))
                        }
                        OutlinedButton(
                            modifier = Modifier.weight(1f),
                            onClick = {
                                bridgeDispatcher.declinePendingEnrollment()
                                pendingReq = null
                            },
                        ) {
                            Text(text = stringResource(id = R.string.approval_decline_button))
                        }
                    }
                }
            }
        }

        // 1. Primary Google Account Sign-In Card (One Single Clear Way!)
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (pairedNames.isNotEmpty()) {
                    Text(
                        text = stringResource(id = R.string.hero_connected_title, pairedNames.first()),
                        style = MaterialTheme.typography.titleLarge,
                    )
                    Text(
                        text = stringResource(id = R.string.hero_connected_body, modelName),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                } else {
                    Text(
                        text = stringResource(id = R.string.hero_ready_title),
                        style = MaterialTheme.typography.titleLarge,
                    )
                    Text(
                        text = stringResource(id = R.string.hero_ready_body, modelName),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }

                val activeEmail = googleEmail
                if (activeEmail != null) {
                    val hasRemoteToken =
                        RemoteRelayTokenStore.hasValidToken(vault, bridgeDispatcher.googleAccountSub())
                    val remoteOnline = LanBridgeRuntime.isRemoteRelayConnected()
                    Text(
                        text = stringResource(id = R.string.google_signed_in_badge, activeEmail),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Text(
                        text =
                            when {
                                remoteOnline -> "Remote access active (Encrypted Relay • 5G & any Wi-Fi)"
                                hasRemoteToken -> "Connecting to Encrypted Relay…"
                                else -> "Tap below once to enable 5G / Remote Wi-Fi access"
                            },
                        style = MaterialTheme.typography.bodySmall,
                        color =
                            if (remoteOnline) {
                                MaterialTheme.colorScheme.primary
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                    )
                    if (!hasRemoteToken) {
                        Button(
                            enabled = !signingInGoogle,
                            onClick = launchGoogleSignIn,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(text = "Enable Remote Access (5G / Any Wi-Fi)")
                        }
                    }
                    OutlinedButton(
                        onClick = {
                            bridgeDispatcher.setGoogleAccount(null, null)
                            RemoteRelayTokenStore.clear(vault)
                            LanBridgeRuntime.notifyRemoteRelayCredentialsUpdated()
                            googleEmail = null
                        },
                    ) {
                        Text(text = stringResource(id = R.string.google_sign_out_button))
                    }
                } else {
                    Button(
                        enabled = !signingInGoogle,
                        onClick = launchGoogleSignIn,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text =
                                stringResource(
                                    id =
                                        if (signingInGoogle) {
                                            R.string.google_signing_in_button
                                        } else {
                                            R.string.google_sign_in_button
                                        },
                                ),
                        )
                    }
                    val errText = googleError
                    if (!errText.isNullOrBlank()) {
                        Text(
                            text = errText,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                }
            }
        }

        // 2. One-Time Permissions Card (0-Click PC App Control + Pixel Drive)
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = stringResource(id = R.string.setup_card_title),
                    style = MaterialTheme.typography.titleMedium,
                )

                if (disclosureAccepted && accessibilityEnabled) {
                    Text(
                        text = stringResource(id = R.string.accessibility_ready_badge),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = stringResource(id = R.string.turbo_switch_title),
                            style = MaterialTheme.typography.titleSmall,
                            modifier = Modifier.weight(1f).padding(end = 12.dp),
                        )
                        Switch(
                            checked = prefer60Hz,
                            onCheckedChange = { enabled ->
                                HighHzTurboProjectionController.setPreferred60Hz(vault, enabled)
                                prefer60Hz = enabled
                                if (enabled) {
                                    requestTurboWithPcAudio()
                                } else {
                                    HighHzTurboProjectionController.stopTurbo(context)
                                    turbo60HzActive = false
                                }
                            },
                        )
                    }
                    if (prefer60Hz) {
                        if (turbo60HzActive) {
                            Text(
                                text = stringResource(id = R.string.turbo_ready_badge),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.primary,
                            )
                            if (!pcAudioPermGranted) {
                                OutlinedButton(
                                    onClick = {
                                        runCatching { audioPermLauncher.launch(Manifest.permission.RECORD_AUDIO) }
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(text = "Enable PC Audio Routing")
                                }
                            }
                        } else {
                            Text(
                                text = stringResource(id = R.string.turbo_enable_body),
                                style = MaterialTheme.typography.bodySmall,
                            )
                            Button(
                                onClick = { requestTurboWithPcAudio() },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(text = stringResource(id = R.string.turbo_enable_button))
                            }
                        }
                    } else {
                        Text(
                            text = stringResource(id = R.string.turbo_off_badge),
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                } else if (bindGraceCompleted && accessibilityListedInSettings && !accessibilityEnabled) {
                    Text(
                        text = stringResource(id = R.string.accessibility_unbound_after_update_title),
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                    Text(
                        text = stringResource(id = R.string.accessibility_unbound_after_update_body),
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Button(
                        onClick = {
                            ProminentDisclosureStore.setAccepted(vault, true)
                            disclosureAccepted = true
                            runCatching {
                                context.startActivity(
                                    CompanionControlAccessibilityService.createAccessibilitySettingsIntent(),
                                )
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(text = stringResource(id = R.string.accessibility_retoggle_button))
                    }
                    if (isSideloadedApk) {
                        OutlinedButton(
                            onClick = {
                                runCatching {
                                    context.startActivity(
                                        CompanionControlAccessibilityService.createAppDetailsSettingsIntent(context),
                                    )
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(text = stringResource(id = R.string.accessibility_sideload_step2_appinfo_button))
                        }
                    }
                } else {
                    Text(
                        text = stringResource(id = R.string.accessibility_enable_body),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    if (isSideloadedApk) {
                        Text(
                            text = stringResource(id = R.string.accessibility_sideload_hint),
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    Button(
                        onClick = {
                            if (disclosureAccepted) {
                                runCatching {
                                    context.startActivity(
                                        CompanionControlAccessibilityService.createAccessibilitySettingsIntent(),
                                    )
                                }
                            } else {
                                showDisclosureDialog = true
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text =
                                stringResource(
                                    id =
                                        if (isSideloadedApk) {
                                            R.string.accessibility_sideload_step1_button
                                        } else {
                                            R.string.accessibility_enable_button
                                        },
                                ),
                        )
                    }
                    if (isSideloadedApk) {
                        OutlinedButton(
                            onClick = {
                                runCatching {
                                    context.startActivity(
                                        CompanionControlAccessibilityService.createAppDetailsSettingsIntent(context),
                                    )
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(text = stringResource(id = R.string.accessibility_sideload_step2_appinfo_button))
                        }
                    }
                }

                if (storageGranted) {
                    Text(
                        text = stringResource(id = R.string.storage_granted_badge),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Text(
                        text = stringResource(id = R.string.screenshot_sync_ready_badge),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    OutlinedButton(
                        onClick = {
                            if (BuildConfig.ALLOW_ALL_FILES_PERMISSION) {
                                runCatching {
                                    context.startActivity(
                                        StoragePermissionHelper.createAllFilesAccessIntent(context),
                                    )
                                }
                            } else {
                                SafStorageRegistry.clearPersistedTreeUri(context, vault)
                                safFolderLauncher.launch(
                                    SafStorageRegistry.buildSuggestedFolderUri("DCIM"),
                                )
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(text = stringResource(id = R.string.storage_regrant_inline_button))
                    }
                } else {
                    Text(
                        text = stringResource(id = R.string.storage_missing_body, modelName),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    if (BuildConfig.ALLOW_ALL_FILES_PERMISSION) {
                        Button(
                            onClick = {
                                context.startActivity(
                                    StoragePermissionHelper.createAllFilesAccessIntent(context),
                                )
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(text = stringResource(id = R.string.storage_grant_button))
                        }
                        OutlinedButton(
                            onClick = {
                                safFolderLauncher.launch(
                                    SafStorageRegistry.buildSuggestedFolderUri("DCIM"),
                                )
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(text = stringResource(id = R.string.storage_grant_saf_button))
                        }
                    } else {
                        Button(
                            onClick = {
                                safFolderLauncher.launch(
                                    SafStorageRegistry.buildSuggestedFolderUri("DCIM"),
                                )
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(text = stringResource(id = R.string.storage_grant_saf_button))
                        }
                        OutlinedButton(
                            onClick = {
                                safFolderLauncher.launch(
                                    SafStorageRegistry.buildSuggestedFolderUri("Documents"),
                                )
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(text = stringResource(id = R.string.storage_grant_saf_docs_button))
                        }
                    }
                }

                if (!batteryExempt) {
                    TextButton(
                        onClick = {
                            context.startActivity(
                                BatteryOptimizationHelper.createBatterySettingsIntent(),
                            )
                        },
                    ) {
                        Text(text = stringResource(id = R.string.battery_exempt_button))
                    }
                }
            }
        }

        // 2b. Always-Accessible Reconnect & Re-authorize Card for Every Permission & Connection
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Row(
                    modifier =
                        Modifier
                            .fillMaxWidth()
                            .clickable { showReauthPanel = !showReauthPanel },
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(id = R.string.reauth_card_title),
                        style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        text = if (showReauthPanel) "▲" else "▼",
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
                Text(
                    text = stringResource(id = R.string.reauth_card_body),
                    style = MaterialTheme.typography.bodySmall,
                )

                val notice = reauthNotice
                if (!notice.isNullOrBlank()) {
                    Text(
                        text = notice,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }

                if (showReauthPanel) {
                    if (BuildConfig.ALLOW_ALL_FILES_PERMISSION) {
                        OutlinedButton(
                            onClick = {
                                runCatching {
                                    context.startActivity(
                                        StoragePermissionHelper.createAllFilesAccessIntent(context),
                                    )
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(text = stringResource(id = R.string.reauth_storage_all_files_button))
                        }
                    }
                    OutlinedButton(
                        onClick = {
                            SafStorageRegistry.clearPersistedTreeUri(context, vault)
                            storageGranted = SafStorageRegistry.isAnyStorageConfigured(context, vault)
                            safFolderLauncher.launch(
                                SafStorageRegistry.buildSuggestedFolderUri("DCIM"),
                            )
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(text = stringResource(id = R.string.reauth_storage_saf_button))
                    }
                    OutlinedButton(
                        onClick = {
                            ProminentDisclosureStore.setAccepted(vault, true)
                            disclosureAccepted = true
                            runCatching {
                                context.startActivity(
                                    CompanionControlAccessibilityService.createAccessibilitySettingsIntent(),
                                )
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(text = stringResource(id = R.string.reauth_accessibility_button))
                    }
                    if (isSideloadedApk) {
                        OutlinedButton(
                            onClick = {
                                runCatching {
                                    context.startActivity(
                                        CompanionControlAccessibilityService.createAppDetailsSettingsIntent(context),
                                    )
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(text = stringResource(id = R.string.accessibility_sideload_step2_appinfo_button))
                        }
                    }
                    OutlinedButton(
                        onClick = {
                            HighHzTurboProjectionController.setPreferred60Hz(vault, true)
                            prefer60Hz = true
                            HighHzTurboProjectionController.stopTurbo(context)
                            turbo60HzActive = false
                            autoPromptedTurboThisSession = true
                            requestTurboWithPcAudio()
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(text = stringResource(id = R.string.reauth_turbo_audio_button))
                    }
                    OutlinedButton(
                        onClick = {
                            bridgeDispatcher.setGoogleAccount(null, null)
                            RemoteRelayTokenStore.clear(vault)
                            LanBridgeRuntime.notifyRemoteRelayCredentialsUpdated()
                            googleEmail = null
                            launchGoogleSignIn()
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(text = stringResource(id = R.string.reauth_google_button))
                    }
                    OutlinedButton(
                        onClick = {
                            runCatching {
                                context.startActivity(
                                    BatteryOptimizationHelper.createBatterySettingsIntent(),
                                )
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(text = stringResource(id = R.string.reauth_battery_button))
                    }
                    val resetToastText = stringResource(id = R.string.reauth_reset_pairings_toast)
                    OutlinedButton(
                        onClick = {
                            bridgeDispatcher.clearAllClients()
                            pairedNames = emptyList()
                            pendingReq = null
                            reauthNotice = resetToastText
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(text = stringResource(id = R.string.reauth_reset_pairings_button))
                    }
                }
            }
        }

        // 3. Collapsed Optional Fallback for Local Wi-Fi without Google Account
        TextButton(
            onClick = { showManualPairing = !showManualPairing },
        ) {
            Text(text = stringResource(id = R.string.manual_pairing_toggle))
        }

        if (showManualPairing) {
            OutlinedButton(
                onClick = {
                    val ip = LanBridgeRuntime.localLanIpv4()
                    val port = LanBridgeRuntime.TCP_RPC_PORT
                    val pub = bridgeDispatcher.phonePublicKeyHex
                    val tok = bridgeDispatcher.enrollmentTokenHex()
                    val link = "gbridge://enroll/v2?host=$ip&port=$port&pub=$pub&tok=$tok"
                    val cm = context.getSystemService(ClipboardManager::class.java)
                    cm?.setPrimaryClip(ClipData.newPlainText("gbridge-link", link))
                    copiedBanner = true
                },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(text = stringResource(id = R.string.copy_direct_link_button))
            }
            if (copiedBanner) {
                Text(
                    text = stringResource(id = R.string.direct_link_copied),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary,
                )
            }
        }

        if (pairedNames.isNotEmpty()) {
            OutlinedButton(
                onClick = {
                    bridgeDispatcher.clearAllClients()
                    pairedNames = emptyList()
                },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(text = stringResource(id = R.string.disconnect_button))
            }
        }

        Text(
            text = stringResource(id = R.string.security_footer),
            style = MaterialTheme.typography.labelSmall,
        )

        if (privacyConsent.legalAccepted) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = stringResource(id = R.string.diagnostics_switch_title),
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f).padding(end = 12.dp),
                        )
                        Switch(
                            checked = privacyConsent.analyticsOptIn,
                            onCheckedChange = { enabled ->
                                diagnosticsErasedNotice = false
                                privacyConsent =
                                    PrivacyAndTelemetryManager.updateConsent(
                                        vault = vault,
                                        legalAccepted = true,
                                        analyticsOptIn = enabled,
                                    )
                                if (enabled) {
                                    scope.launch {
                                        PrivacyAndTelemetryManager.trackEventAsync(
                                            vault = vault,
                                            eventName = "consent_updated",
                                            modeTag = "opt_in",
                                        )
                                    }
                                }
                            },
                        )
                    }
                    OutlinedButton(
                        onClick = { showLegalDialog = true },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(text = stringResource(id = R.string.consent_read_policy_button))
                    }
                    if (privacyConsent.analyticsOptIn || privacyConsent.cohortId != null) {
                        TextButton(
                            onClick = {
                                scope.launch {
                                    privacyConsent =
                                        PrivacyAndTelemetryManager.eraseDiagnosticDataAsync(vault)
                                    draftAnalyticsOptIn = false
                                    diagnosticsErasedNotice = true
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(text = stringResource(id = R.string.diagnostics_delete_button))
                        }
                    }
                    if (diagnosticsErasedNotice) {
                        Text(
                            text = stringResource(id = R.string.diagnostics_deleted_badge),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun AndroidPrivacyLegalDialog(onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = stringResource(id = R.string.legal_dialog_title)) },
        text = {
            Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                Text(
                    text = stringResource(id = R.string.legal_dialog_body),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        },
        confirmButton = {
            Button(onClick = onDismiss) {
                Text(text = stringResource(id = R.string.legal_dialog_close))
            }
        },
    )
}

@Composable
private fun AndroidFeedbackDialog(
    vault: SecretVault,
    deviceId: String,
    reporterEmail: String?,
    pairedCount: Int,
    turbo60HzActive: Boolean,
    onSubmitted: () -> Unit,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var kind by remember { mutableStateOf("bug") }
    var message by remember { mutableStateOf("") }
    var submitting by remember { mutableStateOf(false) }
    var errorText by remember { mutableStateOf<String?>(null) }
    var confirmReason by remember { mutableStateOf<String?>(null) }

    val sendNow: (Boolean) -> Unit = { force ->
        submitting = true
        errorText = null
        scope.launch {
            val res =
                PrivacyAndTelemetryManager.submitFeedbackAsync(
                    vault = vault,
                    deviceId = deviceId,
                    kind = kind,
                    message = message,
                    forceSubmit = force,
                    reporterEmail = reporterEmail,
                    pairedCount = pairedCount,
                    turbo60HzActive = turbo60HzActive,
                )
            submitting = false
            res
                .onSuccess { outcome ->
                    if (outcome.status == "needs_confirmation") {
                        confirmReason = outcome.reason ?: "Send anyway?"
                    } else {
                        scope.launch {
                            PrivacyAndTelemetryManager.trackEventAsync(vault, "feedback_submitted")
                        }
                        onSubmitted()
                    }
                }.onFailure { err ->
                    errorText = err.message ?: "Failed to send feedback."
                }
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = stringResource(id = R.string.feedback_dialog_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf(
                        "bug" to stringResource(id = R.string.feedback_kind_bug),
                        "idea" to stringResource(id = R.string.feedback_kind_idea),
                        "other" to stringResource(id = R.string.feedback_kind_other),
                    ).forEach { (value, label) ->
                        if (kind == value) {
                            Button(
                                modifier = Modifier.weight(1f),
                                onClick = { kind = value },
                            ) {
                                Text(text = label, maxLines = 1)
                            }
                        } else {
                            OutlinedButton(
                                modifier = Modifier.weight(1f),
                                onClick = { kind = value },
                            ) {
                                Text(text = label, maxLines = 1)
                            }
                        }
                    }
                }
                OutlinedTextField(
                    value = message,
                    onValueChange = {
                        if (it.length <= 4000) {
                            message = it
                            confirmReason = null
                        }
                    },
                    placeholder = { Text(text = stringResource(id = R.string.feedback_input_placeholder)) },
                    minLines = 3,
                    maxLines = 6,
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(
                    text = "${message.length} / 4000 · ${stringResource(id = R.string.feedback_disclosure_hint)}",
                    style = MaterialTheme.typography.labelSmall,
                )
                val warn = confirmReason
                if (!warn.isNullOrBlank()) {
                    Text(
                        text = warn,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Button(
                        enabled = !submitting,
                        onClick = { sendNow(true) },
                    ) {
                        Text(text = stringResource(id = R.string.feedback_force_submit_button))
                    }
                }
                val err = errorText
                if (!err.isNullOrBlank()) {
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !submitting && message.trim().isNotEmpty(),
                onClick = { sendNow(false) },
            ) {
                Text(text = stringResource(id = R.string.feedback_submit_button))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(text = stringResource(id = R.string.disclosure_decline_button))
            }
        },
    )
}
