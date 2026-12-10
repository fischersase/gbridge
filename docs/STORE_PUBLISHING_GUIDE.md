# Offizieller Store-Veröffentlichungsleitfaden (`gbridge v5.0.0`)

Dieser Leitfaden führt dich Schritt für Schritt durch die offizielle Veröffentlichung von **`gbridge v5.0.0`** im **Google Play Store** (Android `.aab`, `targetSdk = 36`, 16-KB-Page-Size-kompatibel) und im **Microsoft Store** (Windows 11 `.msix`) — mit **1-Klick Google-Login**, **0 Klicks am Smartphone** beim Öffnen von Apps am PC und **0 % Hintergrund-Spiegelung**.

---

## Teil 1: Google Play Store (Android App Bundle `.aab`)

### 1. Fertige Store-Artefakte & Grafiken
Alle für die Google Play Console benötigten Dateien liegen bereits fix und fertig im Repository bzw. im Release `v5.0.0`:
- **Signiertes Play-Store-App-Bundle (`targetSdk = 36`, `versionCode = 14`):** `dist/gbridge-play-release.aab` (bzw. `android/app/build/outputs/bundle/playRelease/app-play-release.aab`)
- **App-Symbol (`512 × 512 px`, 24-Bit-RGB ohne transparente Ecken):** `packaging/store-assets/play-store-icon-512.png`
- **Funktionsgrafik (`1024 × 500 px`, 24-Bit-RGB):** `packaging/store-assets/play-store-feature-graphic-1024x500.png`
- **Statische Website & Datenschutzerklärung (für Hosting z. B. via Cloudflare Pages / eigener Domain):** `docs/site/index.html` und `docs/site/privacy.html` (Markdown-Quelle: `docs/PRIVACY_POLICY.md`)

> [!IMPORTANT]
> **Google Play App-Signatur & 1-Tap Google Sign-In:**
> Sobald du `gbridge-play-release.aab` in der Google Play Console hochlädst, zeigt dir die Play Console unter **Einrichten → App-Signatur** das **App-Signaturzertifikat (`SHA-1`)** von Google Play an. Lege in deiner Google Cloud Console (*Clients → + Client erstellen → Android*, Paketname `dev.gbridge.companion`) zusätzlich einen zweiten Android-Eintrag mit diesem Play-Store-`SHA-1` an, damit das 1-Tap Google-Login sowohl bei Direkt-APK-Installation als auch aus dem Google Play Store nahtlos funktioniert.

### 2. Pflichtformulare unter „App-Inhalte“ in der Google Play Console

1. **Datenschutzerklärung:**
   Lade den Ordner `docs/site/` auf eine statische Domain hoch und trage die URL zu `privacy.html` ein.
2. **Sicherheit der Daten (Data Safety):**
   - *Erhebt oder teilt deine App erforderliche Nutzerdatentypen?* → **Nein** (`gbridge` betreibt keine Server, keine Telemetrie und teilt keinerlei Daten mit Dritten; sämtliche Daten werden ausschließlich lokal und Ende-zu-Ende-verschlüsselt zwischen dem eigenen Smartphone und dem eigenen PC übertragen).
3. **Erklärung zu Vordergrunddiensten (`Foreground Service Permissions`):**
   - `CONNECTED_DEVICE` (*einziger Vordergrunddienst in `v5.0.0`!*):
     > *„Hält die Ende-zu-Ende-verschlüsselte lokale WLAN-Direktverbindung zwischen dem Android-Smartphone und dem gekoppelten Windows-11-PC des Nutzers für Datei-Explorer-Zugriff, Zwischenablage und App-Start aktiv.“*
4. **Erklärung zur `AccessibilityService`-API (`CompanionControlAccessibilityService`):**
   - *Kategorie:* Gerätesteuerung / Cross-Device-Companion durch den Nutzer selbst.
   - *Begründungstext (Vorlage zum Kopieren):*
     > „gbridge ist eine lokale Cross-Device-Companion-App zwischen dem Android-Smartphone und dem eigenen Windows-11-PC des Nutzers. Die AccessibilityService-API wird ausschließlich verwendet, nachdem der Nutzer dem vorgeschalteten Prominent-Disclosure-Dialog aktiv zugestimmt hat, und ausschließlich solange der Nutzer aktiv eine Smartphone-App auf seinem gekoppelten PC geöffnet hat, um: (1) isoliert nur dieses einzelne App-Fenster per Android-14+-`takeScreenshotOfWindow` Ende-zu-Ende-verschlüsselt im lokalen WLAN an den eigenen PC zu übertragen, (2) währenddessen das physische OLED-Display lokal schwarz abzudunkeln (und beim Schließen am PC sofort zu beenden) sowie (3) die eigenen Mausklicks, Scroll-Gesten (`dispatchGesture`) und Tastatureingaben (`ACTION_SET_TEXT`) des Nutzers auszuführen. Es werden keinerlei Daten im Hintergrund gelesen, aufgezeichnet oder an externe Server übertragen.“
   - *30-Sekunden-Kurzvideo (Pflicht bei Google Play für `AccessibilityService`):*
     1. Öffnen von `gbridge` am Pixel → Tippen auf **„Einmalig aktivieren“** unter *0-Klick PC-App-Steuerung*.
     2. Der **Prominent-Disclosure-Dialog** erscheint → Tippen auf **„Zustimmen & Einstellungen öffnen“**.
     3. Einschalten von **„gbridge 0-Klick PC-App-Steuerung“** → Klick am Windows-PC auf z. B. *Chess.com*: Die App erscheint mit **0 Klicks am Handy** direkt im Windows-Fenster, während das Pixel-Display dunkel bleibt.
     Lade das Video als *„Nicht gelistet“* auf YouTube hoch und trage den Link in das Play-Console-Formular ein.

---

## Teil 2: Microsoft Store (Windows 11 `.msix` ohne SmartScreen-Warnung)

### 1. Microsoft Partner Center Konto (für Einzelentwickler kostenlos)
1. Öffne `https://partner.microsoft.com/dashboard/windowsoverview` und registriere dein kostenloses Einzelentwickler-Konto (**0 EUR**).
2. Reserviere den App-Namen **`gbridge`** (*MSIX / PWA*) und kopiere unter **Produktverwaltung → Produktidentität** deine drei Werte:
   - `Package/Identity/Name`
   - `Package/Identity/Publisher` (`CN=...`)
   - `Package/Properties/PublisherDisplayName`

### 2. Offizielles `.msix`-Paket bauen
Das Store-MSIX enthält **ausschließlich** `gbridge-desktop.exe` sowie sämtliche MSIX-Kachelgrafiken (`Square44x44Logo`, `Square71x71Logo`, `Square150x150Logo`, `Wide310x150Logo`, `Square310x310Logo`, `StoreLogo`) und bindet das Smartphone-Dateisystem nativ über Windows 11s `cfapi.dll` (mit dem offiziellen `gbridge`-App-Icon) in die Explorer-Seitenleiste ein:

```powershell
cd packaging\windows
.\build-msix.ps1 `
  -Version "5.0.0.0" `
  -IdentityName "<DEIN_PARTNER_CENTER_IDENTITY_NAME>" `
  -Publisher "<DEIN_PARTNER_CENTER_PUBLISHER_CN>"
```

### 3. Upload & kostenlose Microsoft-Store-Signierung
1. Lade `dist\gbridge-5.0.0.0-x64.msix` im Microsoft Partner Center unter **Pakete** hoch (Microsoft signiert das Paket nach bestandener Prüfung automatisch und kostenlos mit dem offiziellen Microsoft-Store-Zertifikat — 0 Windows-SmartScreen-Warnungen).
2. Hinweis für die Zertifizierung (`runFullTrust`):
   > *"gbridge is an end-to-end encrypted local Wi-Fi companion desktop app for Android smartphones. It uses `runFullTrust` to register a per-user Windows Cloud Files (`cfapi.dll`) Explorer Sync Root under `%LOCALAPPDATA%\gbridge\PixelDrive`, synchronize the OS clipboard, and display single-window apps from the user's paired Android phone running the gbridge companion app on the same local network."*
