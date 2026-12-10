# Datenschutzerklärung / Privacy Policy — `gbridge`

*Stand / Effective Date: 2026-12-08 (Version 5.0.0)*

---

## Deutsch — Datenschutzerklärung

### 1. Grundsatz: 100 % lokal, Ende-zu-Ende-verschlüsselt, keine Cloud
`gbridge` verbindet dein Android-Smartphone (z. B. Google Pixel) ausschließlich **direkt in deinem eigenen lokalen Netzwerk (WLAN / USB)** mit deinem eigenen Computer (Windows 11 / Linux).
- **Keine Server / keine Cloud:** `gbridge` betreibt keine Backend-Server, keine Telemetrie, kein Tracking, keine Werbung und keine Analyse-SDKs (kein Firebase Analytics, kein Crashlytics, keine Werbe-ID).
- **Ende-zu-Ende-Verschlüsselung:** Sämtliche Verbindungen zwischen Smartphone und PC sind mit gegenseitig gepinnten `Ed25519`-Geräteschlüsseln, ephemerem `X25519`-Schlüsselaustausch (`HKDF-SHA256`) und `AES-256-GCM` verschlüsselt.

### 2. Verarbeitete Daten & Android-Berechtigungen

1. **Lokale Netzwerk- & Hintergrundverbindung (`INTERNET`, `FOREGROUND_SERVICE_CONNECTED_DEVICE`):**
   Wird ausschließlich genutzt, um dein gekoppeltes Smartphone im selben WLAN zu finden (`Zero-PII`-Kennung ohne Gerätenamen/Nutzernamen im Broadcast) und die verschlüsselte Direktverbindung für Datei-Explorer und Zwischenablage aufrechtzuerhalten.
2. **0-Klick Einzelfenster-App-Steuerung (`AccessibilityService` / Bedienungshilfe):**
   Sofern du dem vorgeschalteten Prominent-Disclosure-Dialog in der App aktiv zustimmst und **„gbridge 0-Klick PC-App-Steuerung“** in den Android-Einstellungen einschaltest, nutzt `gbridge` die Android-Bedienungshilfe-API **ausschließlich**, solange du aktiv eine App auf deinem gekoppelten Windows-PC geöffnet hast, um:
   - ausschließlich das einzelne App-Fenster der auf dem PC angeklickten App per `takeScreenshotOfWindow` live und Ende-zu-Ende-verschlüsselt an deinen gekoppelten PC zu übertragen (kein permanentes Screen-Sharing im Hintergrund; geschützte `FLAG_SECURE`-Banking-Ansichten werden vom Betriebssystem automatisch ausgenommen),
   - das physische OLED-Display deines Smartphones während der aktiven Nutzung am PC lokal mit einem schwarzen Vorhang abzudunkeln und diesen beim Schließen oder Minimieren der App am PC sofort wieder zu entfernen (`0,0 Hz` im Hintergrund),
   - deine eigenen Mausklicks, Zieh-/Scroll-Bewegungen (`dispatchGesture`), System-Navigationstasten (*Zurück / Letzte Apps*) und Tastatureingaben (`ACTION_SET_TEXT`) vom gekoppelten PC in dieser App auszuführen.
   - `gbridge` zeichnet **keine** Sitzungen auf, liest **keine** fremden Bildschirminhalte im Hintergrund mit und überträgt **niemals** Daten aus der Bedienungshilfe an Server oder Dritte. Du kannst die Freigabe jederzeit in den Android-Systemeinstellungen widerrufen.
3. **Ordner- & Dateizugriff (`Storage Access Framework` / `DocumentsContract`):**
   Ermöglicht deinem gekoppelten PC den Lese- und Schreibzugriff ausschließlich auf den Ordner, den du aktiv auf deinem Smartphone freigegeben hast, damit dieser als Laufwerk / Explorer-Ordner unter Windows 11 angezeigt wird.
4. **Zwischenablage (`ClipboardManager` / Quick Settings Tile / Teilen-Menü):**
   Synchronisiert von dir kopierte Texte oder Bilder lokal und verschlüsselt zwischen Smartphone und gekoppeltem PC. Als sensibel markierte Passwörter (`EXTRA_IS_SENSITIVE` / Passwort-Manager-Inhalte) werden automatisch von der Übertragung ausgeschlossen.
5. **1-Klick Google-Anmeldung (`OpenID Connect` / `openid email profile`):**
   Wenn du dich auf PC und Smartphone mit deinem Google-Konto anmeldest, prüft `gbridge` lokal kryptografisch (`HMAC-SHA256` & `RS256` `id_token` gebunden an deinen `Ed25519`-Geräteschlüssel), ob auf beiden Geräten dasselbe Konto angemeldet ist, damit sich deine eigenen Geräte ohne Zahlencodes oder Entwicklerfelder sofort sicher koppeln. Deine Identitäts-Tokens verbleiben ausschließlich lokal im Betriebssystem-Schlüsselspeicher (`Windows Credential Locker` / `Android Keystore`) und werden an keinen Drittserver gesendet.

### 3. Speicherung & Löschung
Kryptografische Geräteschlüssel werden ausschließlich lokal im Hardware-geschützten Schlüsselspeicher deines Geräts (`Android Keystore` bzw. `Windows Credential Locker`) abgelegt. Mit einem Klick auf **„Trennen & Abmelden“** oder durch Deinstallation der App werden alle gekoppelten Schlüssel sofort gelöscht.

### 4. Kontakt
Verantwortlicher Entwickler: Sebastian Fischer — Kontakt über das offizielle Projekt-Repository: https://github.com/fischersase/gbridge

---

## English — Privacy Policy

### 1. Core Principle: 100% Local, End-to-End Encrypted, Zero Cloud
`gbridge` connects your Android phone directly to your own computer (Windows 11 / Linux) **exclusively over your local network (Wi-Fi / USB)**.
- **No Servers / Zero Telemetry:** `gbridge` operates zero cloud servers, zero analytics, zero crash-reporting trackers, and zero advertising SDKs.
- **End-to-End Encryption:** All traffic between your phone and PC is mutually authenticated and encrypted using pinned `Ed25519` keys, ephemeral `X25519` ECDH (`HKDF-SHA256`), and `AES-256-GCM`.

### 2. Permissions & Local Data Processing
- **0-Click Single-Window App Control (`AccessibilityService` API):** Enabled only after you explicitly accept the in-app Prominent Disclosure. Used **strictly while an app is actively open on your paired PC** to capture only that single target application window (`takeScreenshotOfWindow`), dim the physical phone OLED screen with a local black privacy curtain during active PC use (immediately stopping capture and removing the curtain when the PC app window is closed or minimized), and execute your own mouse clicks, scroll/drag gestures, navigation actions, and keyboard text inputs from your paired PC. `gbridge` **never** records sessions, never captures in the background, and never transmits any screen or personal data to any server or third party.
- **Folder Sharing (`Storage Access Framework`):** Grants your paired PC encrypted local access strictly to the folder you explicitly select on your phone.
- **Clipboard Sync:** Transfers copied items locally between your paired devices while automatically suppressing password-manager items marked sensitive by the OS.
- **1-Click Google Sign-In (`OpenID Connect` / `openid email profile`):** Used solely for local cryptographic verification (`RS256` `id_token` bound to your device's `Ed25519` public key) so your own PC and phone signed into the same Google Account pair automatically on your local Wi-Fi without manual codes. Tokens never leave your own devices.

### 3. Data Retention & Deletion
Device trust keys reside solely in your local hardware keystore (`Android Keystore` / `Windows Credential Manager`) and are purged immediately when you click **Disconnect & Sign Out** or uninstall the application.
