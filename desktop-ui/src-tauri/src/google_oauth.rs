//! RFC 8252 Google OAuth 2.0 Loopback + PKCE (`S256`) browser flow & RS256 JWKS verification.

use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

use gbridge_daemon::{
    GOOGLE_JWKS_URL, GOOGLE_TOKEN_ENDPOINT, JwksDocument, VerifiedGoogleIdentity,
    start_loopback_pkce_login_with_hint, verify_google_id_token, verify_refreshed_google_id_token,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
struct GoogleTokenResponse {
    id_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
}

pub struct GoogleBrowserLoginOutput {
    pub identity: VerifiedGoogleIdentity,
    pub refresh_token: Option<String>,
}

#[derive(Debug, Serialize)]
struct ControlPlaneTokenExchangeReq<'a> {
    client_id: &'a str,
    code: &'a str,
    code_verifier: &'a str,
    redirect_uri: &'a str,
}

#[derive(Debug, Serialize)]
struct ControlPlaneTokenRefreshReq<'a> {
    client_id: &'a str,
    refresh_token: &'a str,
}

fn configured_control_plane_oauth_base() -> Option<String> {
    let base = std::env::var("GBRIDGE_CONTROL_PLANE_URL")
        .ok()
        .or_else(|| option_env!("GBRIDGE_CONTROL_PLANE_URL").map(str::to_owned))?;
    let clean = base.trim().trim_end_matches('/');
    if clean.starts_with("https://")
        || clean.starts_with("http://127.0.0.1:")
        || clean.starts_with("http://localhost:")
    {
        Some(clean.to_owned())
    } else {
        None
    }
}

fn configured_control_plane_oauth_proxy_url() -> Option<String> {
    configured_control_plane_oauth_base()
        .map(|clean| format!("{clean}/api/v1/oauth/google/exchange"))
}

#[derive(Debug, Deserialize)]
struct GoogleTokenErrorPayload {
    error: Option<String>,
    error_description: Option<String>,
}

fn shared_oauth_http_client() -> Result<&'static reqwest::Client, String> {
    static CLIENT: OnceLock<Option<reqwest::Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            gbridge_crypto::install_default_crypto_provider();
            reqwest::Client::builder()
                .timeout(Duration::from_secs(12))
                .pool_idle_timeout(Duration::from_secs(30))
                .build()
                .ok()
        })
        .as_ref()
        .ok_or_else(|| "Failed to initialize TLS HTTP client.".to_owned())
}

pub fn open_system_browser(url: &str) -> Result<(), String> {
    if !url.starts_with("https://accounts.google.com/") {
        return Err("Refusing to open non-Google OAuth URL".to_owned());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;
        // Use `rundll32.exe url.dll,FileProtocolHandler` so `cmd.exe` never parses `&` metacharacters!
        Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .creation_flags(CREATE_NO_WINDOW_FLAG)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Could not open system browser: {e}"))
    }
    #[cfg(target_os = "linux")]
    {
        Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Could not open system browser: {e}"))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = url;
        Err("Unsupported OS for browser launch".to_owned())
    }
}

/// Execute a full Google Sign-In flow in the user's system browser using OAuth 2.0 Loopback + PKCE
/// (`S256`) and verify the returned RS256 `id_token` + `nonce` binding to `local_ed25519_pubkey`.
pub async fn run_google_browser_login(
    client_id: &str,
    client_secret: Option<&str>,
    local_ed25519_pubkey: &[u8; 32],
    login_hint: Option<&str>,
) -> Result<GoogleBrowserLoginOutput, String> {
    let pkce_req =
        start_loopback_pkce_login_with_hint(client_id, local_ed25519_pubkey, login_hint).await?;
    let auth_url = pkce_req.auth_url.clone();
    let redirect_uri = pkce_req.redirect_uri.clone();
    let verifier = pkce_req.code_verifier.clone();
    let cid = pkce_req.client_id.clone();

    open_system_browser(&auth_url)?;
    let auth_code = pkce_req
        .await_authorization_code(Duration::from_secs(180))
        .await?;

    let http = shared_oauth_http_client()?;

    // SEC-03: Prefer stateless server-side OAuth PKCE token proxy when configured so no
    // `GOCSPX-` client_secret ever needs to reside inside distributed client binaries!
    let token_http_resp = if let Some(proxy_url) =
        configured_control_plane_oauth_proxy_url().filter(|_| client_secret.is_none())
    {
        http.post(&proxy_url)
            .json(&ControlPlaneTokenExchangeReq {
                client_id: &cid,
                code: &auth_code,
                code_verifier: &verifier,
                redirect_uri: &redirect_uri,
            })
            .send()
            .await
            .map_err(|e| format!("gbridge OAuth-Token-Proxy nicht erreichbar: {e}"))?
    } else {
        let mut form: Vec<(&str, &str)> = vec![
            ("client_id", &cid),
            ("code", &auth_code),
            ("code_verifier", &verifier),
            ("grant_type", "authorization_code"),
            ("redirect_uri", &redirect_uri),
        ];
        if let Some(sec) = client_secret.map(str::trim).filter(|s| !s.is_empty()) {
            form.push(("client_secret", sec));
        }
        http.post(GOOGLE_TOKEN_ENDPOINT)
            .form(&form)
            .send()
            .await
            .map_err(|e| format!("Google-Token-Austausch fehlgeschlagen: {e}"))?
    };
    if !token_http_resp.status().is_success() {
        let status = token_http_resp.status();
        let err_body = token_http_resp.json::<GoogleTokenErrorPayload>().await.ok();
        let code = err_body
            .as_ref()
            .and_then(|b| b.error.as_deref())
            .unwrap_or("oauth_error");
        let desc = err_body
            .as_ref()
            .and_then(|b| b.error_description.as_deref())
            .unwrap_or("");
        if code == "invalid_client" || desc.to_ascii_lowercase().contains("client_secret") {
            return Err(
                "GOOGLE_OAUTH_SECRET_REQUIRED: Bitte verwende in Google Cloud eine OAuth-Client-ID vom Typ „Desktop-App“ und gib Client-ID sowie Clientschlüssel (GOCSPX-…) an."
                    .to_owned(),
            );
        }
        if code == "redirect_uri_mismatch" {
            return Err(
                "GOOGLE_OAUTH_DESKTOP_TYPE_REQUIRED: Bitte lege in Google Cloud eine OAuth-Client-ID vom Typ „Desktop-App“ (nicht „Webanwendung“) an."
                    .to_owned(),
            );
        }
        return Err(format!(
            "Google-Token-Server antwortete mit HTTP {status} ({code})."
        ));
    }
    let token_payload: GoogleTokenResponse = token_http_resp
        .json()
        .await
        .map_err(|_| "Ungültige OIDC-Token-Antwort von Google.".to_owned())?;

    let jwks: JwksDocument = http
        .get(GOOGLE_JWKS_URL)
        .send()
        .await
        .map_err(|e| format!("Google-JWKS konnte nicht geladen werden: {e}"))?
        .json()
        .await
        .map_err(|_| "Ungültiges Google-JWKS-Dokument.".to_owned())?;

    let verified = verify_google_id_token(
        &token_payload.id_token,
        &jwks,
        Some(&cid),
        local_ed25519_pubkey,
        None,
    )?;
    Ok(GoogleBrowserLoginOutput {
        identity: verified,
        refresh_token: token_payload
            .refresh_token
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
    })
}

/// Silently mints a fresh Google RS256 `id_token` in ~120 ms with zero browser interaction using
/// the user's OS-Keyring-stored `refresh_token`, eliminating any 1-hour expiry or sign-out/sign-in
/// across app updates and reboots.
pub async fn silently_refresh_google_id_token(
    client_id: &str,
    client_secret: Option<&str>,
    refresh_token: &str,
    existing: &VerifiedGoogleIdentity,
) -> Result<VerifiedGoogleIdentity, String> {
    let cid = client_id.trim();
    let rtok = refresh_token.trim();
    if cid.is_empty() || rtok.is_empty() {
        return Err("Missing client_id or refresh_token".to_owned());
    }

    let http = shared_oauth_http_client()?;

    let token_resp = if let Some(base) =
        configured_control_plane_oauth_base().filter(|_| client_secret.is_none())
    {
        http.post(format!("{base}/api/v1/oauth/google/refresh"))
            .json(&ControlPlaneTokenRefreshReq {
                client_id: cid,
                refresh_token: rtok,
            })
            .send()
            .await
            .map_err(|e| format!("OAuth-Refresh-Proxy nicht erreichbar: {e}"))?
    } else {
        let mut form: Vec<(&str, &str)> = vec![
            ("client_id", cid),
            ("refresh_token", rtok),
            ("grant_type", "refresh_token"),
        ];
        if let Some(sec) = client_secret.map(str::trim).filter(|s| !s.is_empty()) {
            form.push(("client_secret", sec));
        }
        http.post(GOOGLE_TOKEN_ENDPOINT)
            .form(&form)
            .send()
            .await
            .map_err(|e| format!("Google-Token-Refresh fehlgeschlagen: {e}"))?
    };

    if !token_resp.status().is_success() {
        return Err(format!(
            "Google-Refresh fehlgeschlagen (HTTP {})",
            token_resp.status()
        ));
    }
    let payload: GoogleTokenResponse = token_resp
        .json()
        .await
        .map_err(|_| "Ungültige Refresh-Antwort.".to_owned())?;

    let jwks: JwksDocument = http
        .get(GOOGLE_JWKS_URL)
        .send()
        .await
        .map_err(|e| format!("Google-JWKS Fehler: {e}"))?
        .json()
        .await
        .map_err(|_| "Ungültiges JWKS.".to_owned())?;

    let mut refreshed =
        verify_refreshed_google_id_token(&payload.id_token, &jwks, cid, &existing.sub, None)?;
    if refreshed.display_name.is_none() {
        refreshed.display_name.clone_from(&existing.display_name);
    }
    Ok(refreshed)
}
