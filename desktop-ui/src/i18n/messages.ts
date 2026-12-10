export type Locale = "de" | "en";

export interface Messages {
  searchPlaceholder: string;
  searchAriaLabel: string;
  quickMenuAriaLabel: string;
  emptyApps: string;
  phoneUnreachableHint: string;
  retryConnectionButton: string;
  repairPhoneButton: string;
  welcomeTitle: string;
  welcomeBody: string;
  signInWithGoogleButton: string;
  signingInWithGoogleButton: string;
  googleSignedInBadge: string;
  googleAutoPairingHint: string;
  googleSignOutButton: string;
  manualWifiToggle: string;
  manualWifiBackToGoogle: string;
  manualWifiEmptyHint: string;
  connectDiscoveredButton: string;
  rescanWifiButton: string;
  waitingApprovalTitle: string;
  waitingApprovalBody: string;
  cancelButton: string;
  guestWifiToggle: string;
  guestWifiPlaceholder: string;
  guestWifiConnectButton: string;
  quickOpenDrive: string;
  quickDrivePermissionHint: string;
  quickInstallDriver: string;
  quickRefreshApps: string;
  quickRingPhone: string;
  quickStopRingPhone: string;
  quickSignOut: string;
  quickHideWindow: string;
  statusAllActive: string;
  driveReadyChip: string;
  driveWaitingPermissionChip: string;
  driveEnableDriverChip: string;
  windowMinimizeAria: string;
  windowCloseAria: string;
  lockPhoneButton: string;
  lockPhoneAria: string;
  phoneLockedBanner: string;
  phoneTakeoverBanner: string;
  backToLauncherButton: string;
  backToLauncherAria: string;
  androidBackButton: string;
  androidAllAppsButton: string;
  androidRecentsButton: string;
  copyAppTextButton: string;
  copyAppTextPickPromptPill: string;
  copyAppTextSuccessPill: string;
  copyAppTextEmptyPill: string;
  lensCopySelectionButton: string;
  lensSelectBlockButton: string;
  lensDoneButton: string;
  pcAudioOnAria: string;
  pcAudioOffAria: string;
  pcAudioActivePill: string;
  pcAudioMutedPill: string;
  pcAudioNeedsTurboPill: string;
  pcMicOnAria: string;
  pcMicOffAria: string;
  pcMicListeningPill: string;
  pcMicSpeechPrivacyPill: string;
  pcMicUnsupportedPill: string;
  fullscreenEnterAria: string;
  fullscreenExitAria: string;
  streamConnectingLabel: string;
  streamHintAccessibilityTitle: string;
  streamHintAccessibilityBody: string;
  streamHintInputUnboundTitle: string;
  streamHintInputUnboundBody: string;
  streamHintLockedTitle: string;
  streamHintLockedBody: string;
  streamHintSecureTitle: string;
  streamHintSecureBody: string;
  feedbackButtonAria: string;
  feedbackModalTitle: string;
  feedbackKindBug: string;
  feedbackKindIdea: string;
  feedbackKindOther: string;
  feedbackPlaceholder: string;
  feedbackScreenshotButton: string;
  feedbackPasteHint: string;
  feedbackDisclosureToggle: string;
  feedbackDisclosureBody: string;
  feedbackSubmitButton: string;
  feedbackForceSubmitButton: string;
  feedbackSuccessBanner: string;
  feedbackSuccessOfflineBanner: string;
  consentStepTitle: string;
  consentStepSubtitle: string;
  consentContinueButton: string;
  consentLegalPrefix: string;
  consentLegalLink: string;
  consentLegalRequiredHint: string;
  consentAnalyticsLabel: string;
  consentAnalyticsSub: string;
  quickAnalyticsOn: string;
  quickAnalyticsOff: string;
  quickDeleteDiagnostics: string;
  diagnosticsDeletedBanner: string;
  quickPrivacyPolicy: string;
  legalModalTitle: string;
  legalCloseButton: string;
  transferCopiedUrlLabel: string;
  transferOpenedUrlLabel: string;
  transferOpenBrowserButton: string;
  transferSavedFileLabel: string;
  transferOpenFileButton: string;
  transferShowFolderButton: string;
  transferSentToPhoneLabel: string;
  headerSignOutAria: string;
  reconnectNowButton: string;
}

const DE_MESSAGES: Messages = {
  searchPlaceholder: "Apps vom Smartphone suchen",
  searchAriaLabel: "Apps vom Smartphone suchen",
  quickMenuAriaLabel: "Schnellaktionen anzeigen",
  emptyApps: "Keine passenden Apps gefunden.",
  phoneUnreachableHint:
    "Keine Rückmeldung vom Smartphone — bitte gbridge am Pixel öffnen oder nach einer Neuinstallation kurz neu koppeln:",
  retryConnectionButton: "Verbindung prüfen & Apps laden",
  repairPhoneButton: "Neu koppeln (Verbindung zurücksetzen)",
  welcomeTitle: "Mit Google anmelden",
  welcomeBody:
    "Melde dich mit demselben Google-Konto wie auf deinem Smartphone an — danach öffnen sich deine Handy-Apps mit 0 Klicks am Handy direkt hier auf Windows, inklusive Copy & Paste und Pixel-Laufwerk.",
  signInWithGoogleButton: "Mit Google anmelden",
  signingInWithGoogleButton: "Bitte im Browser anmelden…",
  googleSignedInBadge: "✓ Google-Konto aktiv: {email}",
  googleAutoPairingHint:
    "Suche automatisch nach deinem Smartphone im selben Google-Konto (kein Code nötig)…",
  googleSignOutButton: "Google-Konto abmelden",
  manualWifiToggle: "Ohne Google-Konto im WLAN suchen",
  manualWifiBackToGoogle: "Zurück zum Google-Login",
  manualWifiEmptyHint:
    "Öffne die gbridge-App auf deinem Smartphone im selben WLAN und klicke auf „Im WLAN neu suchen“.",
  connectDiscoveredButton: "Mit {model} koppeln",
  rescanWifiButton: "Im WLAN neu suchen",
  waitingApprovalTitle: "Auf deinem {model} bestätigen",
  waitingApprovalBody:
    "Tippe auf deinem Smartphone auf „Verbinden erlauben“ (Sicherheitscode {code}).",
  cancelButton: "Abbrechen",
  guestWifiToggle: "Über Direkt-Link koppeln",
  guestWifiPlaceholder: "Kopplungslink aus der Pixel-App einfügen…",
  guestWifiConnectButton: "Verbinden",
  quickOpenDrive: "{model} ({mount}) öffnen",
  quickDrivePermissionHint:
    "Bitte tippe auf deinem Pixel einmalig auf „Dateizugriff erlauben“, dann öffnet sich das Laufwerk sofort.",
  quickInstallDriver: "Laufwerk aktivieren (1 Klick)",
  quickRefreshApps: "App-Liste aktualisieren",
  quickRingPhone: "Handy klingeln",
  quickStopRingPhone: "Klingeln stoppen",
  quickSignOut: "Trennen & Abmelden",
  quickHideWindow: "Minimieren",
  statusAllActive: "0-Klick App-Fenster · Copy & Paste · Laufwerk aktiv",
  driveReadyChip: "{model} ({mount}) öffnen",
  driveWaitingPermissionChip: "Laufwerk {mount} — Am Pixel „Dateizugriff erlauben“ antippen",
  driveEnableDriverChip: "Laufwerk {mount} aktivieren (1 Klick)",
  windowMinimizeAria: "Fenster minimieren",
  windowCloseAria: "Fenster schließen",
  lockPhoneButton: "Pixel sperren",
  lockPhoneAria: "Smartphone sofort sperren",
  phoneLockedBanner: "Smartphone wurde sicher gesperrt.",
  phoneTakeoverBanner: "Auf dem Smartphone übernommen — PC-Ansicht pausiert.",
  backToLauncherButton: "Apps",
  backToLauncherAria: "Zurück zum App-Launcher",
  androidBackButton: "Zurück",
  androidAllAppsButton: "App-Launcher",
  androidRecentsButton: "Letzte Apps",
  copyAppTextButton: "Text markieren & kopieren",
  copyAppTextPickPromptPill:
    "✦ Ziehe über Wörter oder doppelklicke auf ein Wort zum Kopieren (Esc = Beenden)",
  copyAppTextSuccessPill: "✓ In Windows-Zwischenablage kopiert",
  copyAppTextEmptyPill: "Kein auswählbarer Text erkannt",
  lensCopySelectionButton: "Kopieren",
  lensSelectBlockButton: "Absatz wählen",
  lensDoneButton: "Fertig",
  pcAudioOnAria: "PC-Audio aktiv (Klicken zum Stummschalten)",
  pcAudioOffAria: "PC-Audio stumm (Klicken für Ton am PC)",
  pcAudioActivePill: "🔊 Ton läuft auf dem Windows-PC",
  pcAudioMutedPill: "🔇 PC-Audio stumm — Ton auf dem Smartphone",
  pcAudioNeedsTurboPill:
    "Tippe auf deinem Pixel kurz auf „Zulassen“, um 60 Hz + PC-Audio zu aktivieren",
  pcMicOnAria: "Windows-Spracheingabe beenden",
  pcMicOffAria: "Mit Windows-PC-Mikrofon diktieren",
  pcMicListeningPill: "🎙️ Windows-Mikrofon aktiv — sprich zum Tippen (Esc = Stopp)",
  pcMicSpeechPrivacyPill:
    "Aktiviere unter Windows-Einstellungen → Datenschutz → Spracherkennung die Onlinespracherkennung",
  pcMicUnsupportedPill: "Windows-Spracheingabe auf diesem System nicht verfügbar",
  fullscreenEnterAria: "Windows-Vollbild aktivieren (F11)",
  fullscreenExitAria: "Windows-Vollbild beenden (Esc)",
  streamConnectingLabel: "{app} wird geöffnet (Handy-Display bleibt dunkel)…",
  streamHintAccessibilityTitle: "Einmalig 0-Klick-Steuerung am Pixel aktivieren",
  streamHintAccessibilityBody:
    "Öffne die gbridge-App auf deinem Pixel und schalte „0-Klick PC-App-Steuerung“ ein (nach einem manuellen APK-Update in den Bedienungshilfen einmal kurz AUS und wieder EIN schalten).",
  streamHintInputUnboundTitle: "Klick-Steuerung am Pixel nach Update kurz neu einschalten",
  streamHintInputUnboundBody:
    "Android pausiert Bedienungshilfen nach einem manuellen APK-Update im Hintergrund: Öffne am Pixel Einstellungen → Bedienungshilfen → gbridge und schalte den Schalter einmal kurz AUS und wieder EIN — sofort kommen alle Klicks wieder an.",
  streamHintLockedTitle: "Smartphone ist gesperrt",
  streamHintLockedBody:
    "Entsperre dein Pixel kurz (Tipp: Mit Android „Entsperrt lassen / Extend Unlock“ für zuhause oder deine Pixel Watch entfällt auch das).",
  streamHintSecureTitle: "Geschütztes Sicherheitsfenster",
  streamHintSecureBody:
    "Diese Banking- oder Passwort-Ansicht blockiert unter Android jede Bildübertragung. Sobald du fortfährst, erscheint die App sofort wieder hier.",
  feedbackButtonAria: "Feedback senden",
  feedbackModalTitle: "Feedback an gbridge senden",
  feedbackKindBug: "Fehler",
  feedbackKindIdea: "Idee",
  feedbackKindOther: "Sonstiges",
  feedbackPlaceholder:
    "Was funktioniert nicht oder welche Funktion wünschst du dir? (Strg+V fügt direkt einen Screenshot ein)",
  feedbackScreenshotButton: "+ Screenshot anfügen",
  feedbackPasteHint: "Bis zu 3 Bilder (PNG/JPG/WEBP, max. 5 MB) — oder einfach Strg+V drücken",
  feedbackDisclosureToggle: "Was mitgeschickt wird",
  feedbackDisclosureBody:
    "Nur deine Nachricht, optionale Screenshots, App-Version, Betriebssystem und ob aktuell ein Stream aktiv ist. Niemals Zwischenablage, getippter App-Text, Dateinamen oder IP-Klartext.",
  feedbackSubmitButton: "Feedback senden",
  feedbackForceSubmitButton: "Trotzdem übertragen",
  feedbackSuccessBanner: "✓ Danke! Dein Feedback wurde ans Entwicklerteam übermittelt.",
  feedbackSuccessOfflineBanner:
    "✓ Danke! Dein Feedback wurde lokal AES-256-verschlüsselt gespeichert und wird automatisch übertragen.",
  consentStepTitle: "Datenschutz & Einrichtung",
  consentStepSubtitle:
    "gbridge verbindet dein Smartphone direkt und Ende-zu-Ende-verschlüsselt im lokalen Netzwerk — ohne Cloud-Relay.",
  consentContinueButton: "Weiter zur Anmeldung",
  consentLegalPrefix: "Ich akzeptiere die ",
  consentLegalLink: "Datenschutzerklärung & Nutzungsbedingungen",
  consentLegalRequiredHint:
    "Bitte bestätige zuerst die Datenschutzerklärung & Nutzungsbedingungen, um fortzufahren.",
  consentAnalyticsLabel: "Hilf mit, gbridge zu verbessern (optional)",
  consentAnalyticsSub:
    "Anonyme Nutzungs-, Klick- & Leistungsstatistiken teilen (60-Hz-Latenz, Stabilität) — niemals Bildschirminhalte, Texte, Zwischenablage oder Dateien. Jederzeit im Menü abschaltbar & löschbar.",
  quickAnalyticsOn: "Diagnosedaten: Aktiv (Tippen zum Ausschalten)",
  quickAnalyticsOff: "Diagnosedaten: Aus (Tippen zum Helfen)",
  quickDeleteDiagnostics: "Diagnosedaten löschen (DSGVO Art. 17)",
  diagnosticsDeletedBanner: "✓ Alle Diagnosedaten & Kohorten-ID wurden gelöscht.",
  quickPrivacyPolicy: "Datenschutz & Sicherheit",
  legalModalTitle: "Datenschutzerklärung, Nutzungsbedingungen & Sicherheit",
  legalCloseButton: "Schließen",
  transferCopiedUrlLabel: "Link in Windows kopiert",
  transferOpenedUrlLabel: "Link im Windows-Browser geöffnet",
  transferOpenBrowserButton: "Im Browser öffnen ↗",
  transferSavedFileLabel: "{file} in Downloads gespeichert",
  transferOpenFileButton: "Öffnen",
  transferShowFolderButton: "Ordner",
  transferSentToPhoneLabel: "{file} an Pixel-Downloads gesendet",
  headerSignOutAria: "Abmelden & neu anmelden",
  reconnectNowButton: "Jetzt verbinden / neu suchen",
};

const EN_MESSAGES: Messages = {
  searchPlaceholder: "Search apps from your phone",
  searchAriaLabel: "Search apps from your phone",
  quickMenuAriaLabel: "Toggle quick actions",
  emptyApps: "No matching apps found.",
  phoneUnreachableHint:
    "No response from your phone — open gbridge on your Pixel or re-pair if you reinstalled the app:",
  retryConnectionButton: "Check connection & reload apps",
  repairPhoneButton: "Re-pair phone (reset connection)",
  welcomeTitle: "Sign in with Google",
  welcomeBody:
    "Sign in with the same Google Account as on your phone — your phone apps then open directly on Windows with zero taps on your phone, plus live Copy & Paste and Pixel drive.",
  signInWithGoogleButton: "Sign in with Google",
  signingInWithGoogleButton: "Complete sign-in in browser…",
  googleSignedInBadge: "✓ Google Account active: {email}",
  googleAutoPairingHint:
    "Automatically looking for your phone signed into the same Google Account (zero codes needed)…",
  googleSignOutButton: "Sign out of Google",
  manualWifiToggle: "Search Wi-Fi without Google Account",
  manualWifiBackToGoogle: "Back to Google Sign-In",
  manualWifiEmptyHint:
    "Open the gbridge app on your phone on the same Wi-Fi and click 'Scan Wi-Fi again'.",
  connectDiscoveredButton: "Pair with {model}",
  rescanWifiButton: "Scan Wi-Fi again",
  waitingApprovalTitle: "Confirm on your {model}",
  waitingApprovalBody: "Tap 'Allow connection' on your phone (security code {code}).",
  cancelButton: "Cancel",
  guestWifiToggle: "Connect via direct pairing link",
  guestWifiPlaceholder: "Paste pairing link from Pixel app…",
  guestWifiConnectButton: "Connect",
  quickOpenDrive: "Open {model} ({mount})",
  quickDrivePermissionHint:
    "Tap 'Allow file access' once on your Pixel and the drive will mount automatically.",
  quickInstallDriver: "Enable Pixel drive (1 click)",
  quickRefreshApps: "Refresh app list",
  quickRingPhone: "Ring phone",
  quickStopRingPhone: "Stop ringing",
  quickSignOut: "Disconnect & sign out",
  quickHideWindow: "Minimize",
  statusAllActive: "0-Click App Window · Copy & Paste · Drive active",
  driveReadyChip: "Open {model} ({mount})",
  driveWaitingPermissionChip: "Drive {mount} — Tap 'Allow file access' on your Pixel",
  driveEnableDriverChip: "Enable drive {mount} (1 click)",
  windowMinimizeAria: "Minimize window",
  windowCloseAria: "Close window",
  lockPhoneButton: "Lock phone",
  lockPhoneAria: "Lock phone immediately",
  phoneLockedBanner: "Phone locked.",
  phoneTakeoverBanner: "Taken over on phone — PC view paused.",
  backToLauncherButton: "Apps",
  backToLauncherAria: "Back to app launcher",
  androidBackButton: "Back",
  androidAllAppsButton: "App Launcher",
  androidRecentsButton: "Recents",
  copyAppTextButton: "Select & copy text",
  copyAppTextPickPromptPill: "✦ Drag across words or double-click any word to copy (Esc = Exit)",
  copyAppTextSuccessPill: "✓ Copied to Windows clipboard",
  copyAppTextEmptyPill: "No selectable text detected on this screen",
  lensCopySelectionButton: "Copy",
  lensSelectBlockButton: "Select block",
  lensDoneButton: "Done",
  pcAudioOnAria: "PC audio active (click to mute)",
  pcAudioOffAria: "PC audio muted (click to play on PC)",
  pcAudioActivePill: "🔊 Audio playing on Windows PC",
  pcAudioMutedPill: "🔇 PC audio muted — playing on phone",
  pcAudioNeedsTurboPill: "Tap 'Allow' on your Pixel prompt once to enable 60 Hz + PC Audio",
  pcMicOnAria: "Stop Windows voice dictation",
  pcMicOffAria: "Dictate with Windows PC microphone",
  pcMicListeningPill: "🎙️ Listening on Windows mic — speak to type (Esc = Stop)",
  pcMicSpeechPrivacyPill:
    "Enable 'Online speech recognition' in Windows Settings → Privacy & security → Speech",
  pcMicUnsupportedPill: "Windows speech dictation is unavailable on this system",
  fullscreenEnterAria: "Enter Windows fullscreen (F11)",
  fullscreenExitAria: "Exit Windows fullscreen (Esc)",
  streamConnectingLabel: "Opening {app} (phone display stays dark)…",
  streamHintAccessibilityTitle: "Enable 0-Click PC App Control once on your Pixel",
  streamHintAccessibilityBody:
    "Open the gbridge app on your Pixel and toggle on '0-Click PC App Control' (after a manual APK update, toggle it OFF and back ON once in Accessibility Settings).",
  streamHintInputUnboundTitle: "Re-toggle gbridge Accessibility on your Pixel",
  streamHintInputUnboundBody:
    "Android suspends sideloaded Accessibility services after an APK update: on your Pixel, open Settings → Accessibility → gbridge and toggle it OFF and back ON once so clicks reach apps immediately.",
  streamHintLockedTitle: "Phone is locked",
  streamHintLockedBody:
    "Unlock your Pixel briefly (Tip: Enable Android 'Extend Unlock' for home or your Pixel Watch so you never need to unlock manually).",
  streamHintSecureTitle: "Protected security window",
  streamHintSecureBody:
    "This banking or password prompt blocks capture on Android. As soon as you proceed, the app window reappears here automatically.",
  feedbackButtonAria: "Send feedback",
  feedbackModalTitle: "Send feedback to gbridge",
  feedbackKindBug: "Bug",
  feedbackKindIdea: "Idea",
  feedbackKindOther: "Other",
  feedbackPlaceholder:
    "What isn't working or what feature would help you? (Press Ctrl+V to paste a screenshot directly)",
  feedbackScreenshotButton: "+ Attach screenshot",
  feedbackPasteHint: "Up to 3 images (PNG/JPG/WEBP, max 5 MB) — or press Ctrl+V",
  feedbackDisclosureToggle: "What is included",
  feedbackDisclosureBody:
    "Only your message, optional screenshots, app version, OS, and whether a stream is active. Never clipboard contents, typed app text, filenames, or plaintext IPs.",
  feedbackSubmitButton: "Send feedback",
  feedbackForceSubmitButton: "Send anyway",
  feedbackSuccessBanner: "✓ Thank you! Your feedback has been sent to the engineering team.",
  feedbackSuccessOfflineBanner:
    "✓ Thank you! Your feedback was saved locally with AES-256 encryption and will upload automatically.",
  consentStepTitle: "Privacy & Data Protection",
  consentStepSubtitle:
    "gbridge streams your apps and files directly over your local end-to-end encrypted network — with zero cloud relay.",
  consentContinueButton: "Continue",
  consentLegalPrefix: "I have read and agree to the ",
  consentLegalLink: "Privacy Policy & Terms of Service",
  consentLegalRequiredHint:
    "Please accept the Privacy Policy & Terms of Service first to continue.",
  consentAnalyticsLabel: "Help improve gbridge (optional)",
  consentAnalyticsSub:
    "Share anonymous usage, feature-click & performance metrics (60 Hz latency, stability) — never screen pixels, typed text, clipboard, or files. Toggle off or delete anytime in the menu.",
  quickAnalyticsOn: "Diagnostics: On (Click to disable)",
  quickAnalyticsOff: "Diagnostics: Off (Click to help improve)",
  quickDeleteDiagnostics: "Delete diagnostic data (GDPR Art. 17)",
  diagnosticsDeletedBanner: "✓ All diagnostic data & cohort ID have been erased.",
  quickPrivacyPolicy: "Privacy & Security",
  legalModalTitle: "Privacy Policy, Terms of Service & Security",
  legalCloseButton: "Close",
  transferCopiedUrlLabel: "Link copied to Windows",
  transferOpenedUrlLabel: "Opened link in Windows browser",
  transferOpenBrowserButton: "Open in Browser ↗",
  transferSavedFileLabel: "Saved {file} to Downloads",
  transferOpenFileButton: "Open",
  transferShowFolderButton: "Folder",
  transferSentToPhoneLabel: "Sent {file} to Pixel Downloads",
  headerSignOutAria: "Sign out & re-sign in",
  reconnectNowButton: "Reconnect now",
};

export function getMessages(locale: Locale): Messages {
  return locale === "de" ? DE_MESSAGES : EN_MESSAGES;
}

export function detectDefaultLocale(): Locale {
  return "en";
}
