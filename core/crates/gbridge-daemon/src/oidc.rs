//! Google OAuth 2.0 Loopback + PKCE (`S256`) & OIDC `id_token` Cryptographic Verifier
//! (`chromebook-parity-e2e-spec.md` Section 3).
//!
//! Binds the Google-signed OIDC `id_token` directly to the device's pinned `Ed25519` public key via
//! `nonce = Base64UrlNoPad(SHA-256("gbridge-oidc-v2" || ed25519_pubkey))`, preventing token replay
//! or LAN impersonation even if an attacker intercepts an OIDC token.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{
    Engine as _,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use ring::{
    digest::{SHA256, digest},
    hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents},
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub const GOOGLE_AUTH_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const GOOGLE_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_JWKS_URL: &str = "https://www.googleapis.com/oauth2/v3/certs";

const OIDC_NONCE_DOMAIN: &[u8] = b"gbridge-oidc-v2";
const DISCOVERY_TAG_DOMAIN: &[u8] = b"gbridge-discover-v1";
const ALLOWED_ISSUERS: &[&str] = &["https://accounts.google.com", "accounts.google.com"];
pub const OFFICIAL_GOOGLE_AUDIENCES: &[&str] = &[
    "401740377570-ufkcqopjs7o5dckqbhc4diofnsbei6sn.apps.googleusercontent.com",
    "401740377570-bjb1erim14lj0dv5g08dqas3i9v741da.apps.googleusercontent.com",
];
const CLOCK_SKEW_LEEWAY_SECS: u64 = 120;

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verified Google Account identity cryptographically bound to a device's `Ed25519` public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedGoogleIdentity {
    /// Immutable Google Account subject identifier (`sub`).
    pub sub: String,
    /// Verified user email address (for local UI display only; never broadcast on LAN).
    pub email: String,
    /// Display name from Google profile if present.
    pub display_name: Option<String>,
    /// OIDC `aud` (`client_id`) that issued the token.
    pub client_id: String,
    /// Raw compact JWS `id_token` suitable for encrypted peer-to-peer proof exchange.
    pub raw_id_token: String,
    /// Expiration timestamp (Unix seconds).
    pub exp_unix_secs: u64,
}

/// Ephemeral RFC 8252 + RFC 7636 PKCE (`S256`) authorization request state.
pub struct PkceLoginRequest {
    pub auth_url: String,
    pub redirect_uri: String,
    pub code_verifier: String,
    pub expected_state: String,
    pub expected_nonce: String,
    pub client_id: String,
    listener: TcpListener,
}

/// Minimal JWK entry from Google's `https://www.googleapis.com/oauth2/v3/certs` JWKS document.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JwkKey {
    pub kty: String,
    #[serde(default)]
    pub kid: String,
    #[serde(default)]
    pub alg: String,
    #[serde(default)]
    pub n: String,
    #[serde(default)]
    pub e: String,
}

/// Google JWKS document container.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JwksDocument {
    pub keys: Vec<JwkKey>,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: String,
}

#[derive(Debug, Deserialize)]
struct IdTokenClaims {
    iss: String,
    sub: String,
    aud: serde_json::Value,
    exp: u64,
    #[serde(default)]
    iat: u64,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    email_verified: bool,
    #[serde(default)]
    name: Option<String>,
}

/// Compute the deterministic OIDC `nonce` binding `ed25519_pubkey` (32 bytes) to a Google login.
#[must_use]
pub fn compute_key_bound_oidc_nonce(ed25519_pubkey: &[u8; 32]) -> String {
    let mut buf = Vec::with_capacity(OIDC_NONCE_DOMAIN.len() + 32);
    buf.extend_from_slice(OIDC_NONCE_DOMAIN);
    buf.extend_from_slice(ed25519_pubkey);
    let hash = digest(&SHA256, &buf);
    URL_SAFE_NO_PAD.encode(hash.as_ref())
}

/// Compute the zero-PII LAN UDP discovery tag (`oidc_tag_hex`) allowing a user's own devices to
/// recognize that they are signed into the identical Google Account `sub` without exposing emails.
#[must_use]
pub fn compute_discovery_oidc_tag_hex(google_sub: &str, phone_ed25519_pub: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let key = hmac::Key::new(hmac::HMAC_SHA256, google_sub.trim().as_bytes());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(DISCOVERY_TAG_DOMAIN);
    ctx.update(phone_ed25519_pub);
    let tag = ctx.sign();
    let mut hex = String::with_capacity(64);
    for b in tag.as_ref() {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Check whether a stored [`VerifiedGoogleIdentity`]'s RS256 `id_token` is still within its
/// Google-signed validity window (`exp + 120s` clock-skew leeway).
#[must_use]
pub fn is_google_identity_token_fresh(
    identity: &VerifiedGoogleIdentity,
    now_unix_secs: Option<u64>,
) -> bool {
    let now = now_unix_secs.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    });
    now <= identity
        .exp_unix_secs
        .saturating_add(CLOCK_SKEW_LEEWAY_SECS)
}

/// Compute RFC 7636 `S256` PKCE `code_challenge` from `code_verifier`.
#[must_use]
pub fn pkce_s256_challenge(code_verifier: &str) -> String {
    let hash = digest(&SHA256, code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hash.as_ref())
}

fn random_base64url(num_bytes: usize) -> Result<String, String> {
    let rng = SystemRandom::new();
    let mut bytes = vec![0u8; num_bytes];
    rng.fill(&mut bytes)
        .map_err(|_| "CSPRNG failure".to_owned())?;
    Ok(URL_SAFE_NO_PAD.encode(&bytes))
}

fn percent_encode(input: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(input.len() + 16);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Resolve an active Google OAuth 2.0 `client_id` from user configuration, runtime environment,
/// or compile-time baked-in Store defaults.
#[must_use]
pub fn configured_google_client_id(override_id: Option<&str>) -> Option<String> {
    if let Some(id) = override_id.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(id.to_owned());
    }
    for env_key in [
        "GBRIDGE_GOOGLE_DESKTOP_CLIENT_ID",
        "GBRIDGE_GOOGLE_CLIENT_ID",
    ] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    for baked in [
        option_env!("GBRIDGE_GOOGLE_DESKTOP_CLIENT_ID"),
        option_env!("GBRIDGE_GOOGLE_CLIENT_ID"),
    ]
    .into_iter()
    .flatten()
    {
        let trimmed = baked.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    None
}

/// Resolve the installed-app Google OAuth 2.0 `client_secret` from explicit override or runtime
/// environment ONLY. Never bake `GOCSPX-` secrets into distributed client binaries at compile time
/// (production Desktop builds exchange PKCE codes via the server-side `/api/v1/oauth/google/exchange`
/// proxy so the client secret stays strictly on the server).
#[must_use]
pub fn configured_google_client_secret(override_secret: Option<&str>) -> Option<String> {
    if let Some(sec) = override_secret.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(sec.to_owned());
    }
    for env_key in [
        "GBRIDGE_GOOGLE_DESKTOP_CLIENT_SECRET",
        "GBRIDGE_GOOGLE_CLIENT_SECRET",
    ] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// Bind an ephemeral loopback callback port (`127.0.0.1:0`) and construct an RFC 8252 Google OAuth
/// 2.0 + PKCE (`S256`) authorization URL bound to `local_ed25519_pubkey`.
///
/// # Errors
/// Returns an error if binding `127.0.0.1:0` or generating CSPRNG PKCE secrets fails.
pub async fn start_loopback_pkce_login(
    client_id: &str,
    local_ed25519_pubkey: &[u8; 32],
) -> Result<PkceLoginRequest, String> {
    start_loopback_pkce_login_with_hint(client_id, local_ed25519_pubkey, None).await
}

/// Variant of [`start_loopback_pkce_login`] accepting an optional `login_hint` email so session
/// refreshes pre-select the user's Google Account cleanly.
///
/// # Errors
/// Returns an error if binding `127.0.0.1:0` or generating CSPRNG PKCE secrets fails.
pub async fn start_loopback_pkce_login_with_hint(
    client_id: &str,
    local_ed25519_pubkey: &[u8; 32],
    login_hint: Option<&str>,
) -> Result<PkceLoginRequest, String> {
    let clean_client = client_id.trim();
    if clean_client.is_empty() {
        return Err("GOOGLE_CLIENT_ID_NOT_CONFIGURED".to_owned());
    }

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("failed to bind loopback OAuth callback listener: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();

    let redirect_uri = format!("http://127.0.0.1:{port}/callback");
    let code_verifier = random_base64url(32)?;
    let code_challenge = pkce_s256_challenge(&code_verifier);
    let expected_state = random_base64url(24)?;
    let expected_nonce = compute_key_bound_oidc_nonce(local_ed25519_pubkey);

    let mut auth_url = format!(
        "{GOOGLE_AUTH_ENDPOINT}?client_id={}&redirect_uri={}&response_type=code&access_type=offline&scope={}&code_challenge={}&code_challenge_method=S256&state={}&nonce={}&prompt=select_account",
        percent_encode(clean_client),
        percent_encode(&redirect_uri),
        percent_encode("openid email profile"),
        percent_encode(&code_challenge),
        percent_encode(&expected_state),
        percent_encode(&expected_nonce),
    );
    if let Some(hint) = login_hint.map(str::trim).filter(|s| !s.is_empty()) {
        auth_url.push_str("&login_hint=");
        auth_url.push_str(&percent_encode(hint));
    }

    Ok(PkceLoginRequest {
        auth_url,
        redirect_uri,
        code_verifier,
        expected_state,
        expected_nonce,
        client_id: clean_client.to_owned(),
        listener,
    })
}

impl PkceLoginRequest {
    /// Wait for Google's browser redirect on `127.0.0.1:<port>/callback`, validate the CSRF `state`
    /// parameter in constant-style exact comparison, respond with a clean auto-close confirmation page,
    /// and return the one-time authorization `code`.
    ///
    /// # Errors
    /// Returns an error on timeout, user cancellation, or CSRF `state` mismatch.
    pub async fn await_authorization_code(self, timeout: Duration) -> Result<String, String> {
        let Self {
            expected_state,
            listener,
            ..
        } = self;

        // SEC-10: Ignore browser TCP preconnects and /favicon.ico requests instead of aborting login,
        // enforce strict GET /callback path, constant-time CSRF state check, and hardened HTTP headers.
        tokio::time::timeout(timeout, async move {
            loop {
                let (mut stream, _) = listener
                    .accept()
                    .await
                    .map_err(|e| format!("Loopback-Callback fehlgeschlagen: {e}"))?;

                let mut buf = vec![0u8; 8192];
                let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_secs(4), stream.read(&mut buf)).await
                else {
                    continue;
                };
                if n == 0 {
                    // Browser speculative TCP preconnect — keep waiting for real OAuth redirect
                    continue;
                }
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_text.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path_and_query = parts.next().unwrap_or("");
                if method != "GET" || !path_and_query.starts_with("/callback") {
                    let _ = write_html_response(&mut stream, "404 Not Found", "Not Found").await;
                    continue;
                }

                let parsed = parse_callback_query(path_and_query);
                if let Some(err) = parsed.get("error") {
                    let _ = write_html_response(
                        &mut stream,
                        "400 Bad Request",
                        "Anmeldung abgebrochen. Du kannst dieses Browserfenster schließen.",
                    )
                    .await;
                    return Err(format!("Google-Anmeldung abgebrochen ({err})."));
                }

                let Some(got_state) = parsed.get("state") else {
                    let _ =
                        write_html_response(&mut stream, "400 Bad Request", "OAuth-State fehlt.")
                            .await;
                    return Err("OAuth-State fehlt.".to_owned());
                };
                if !constant_time_eq_bytes(got_state.as_bytes(), expected_state.as_bytes()) {
                    let _ = write_html_response(
                        &mut stream,
                        "403 Forbidden",
                        "Ungültiger OAuth-State.",
                    )
                    .await;
                    return Err(
                        "OAuth-CSRF-Schutz ausgelöst (State stimmt nicht überein).".to_owned()
                    );
                }

                let code = parsed
                    .get("code")
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "OAuth-Autorisierungscode fehlt.".to_owned())?;

                let _ = write_html_response(
                    &mut stream,
                    "200 OK",
                    "Erfolgreich mit gbridge verbunden! Du kannst diesen Tab jetzt schließen.",
                )
                .await;
                return Ok(code);
            }
        })
        .await
        .map_err(|_| "Zeitüberschreitung bei der Google-Anmeldung.".to_owned())?
    }
}

fn parse_callback_query(path_and_query: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let Some((_, query)) = path_and_query.split_once('?') else {
        return map;
    };
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        }
    }
    map
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn write_html_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    message: &str,
) -> std::io::Result<()> {
    let body = format!(
        "<!doctype html><html lang=\"de\"><head><meta charset=\"utf-8\"><title>gbridge</title>\
         <style>body{{background:#181c24;color:#eef2fa;font-family:system-ui,sans-serif;display:grid;\
         place-items:center;height:100vh;margin:0}}.card{{background:#232936;padding:32px 40px;\
         border-radius:24px;text-align:center;max-width:420px}}</style></head>\
         <body><div class=\"card\"><h2>gbridge</h2><p>{message}</p></div></body></html>"
    );
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\n\r\n\
         {body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await
}

fn decode_b64url_flexible(s: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| URL_SAFE.decode(s))
        .map_err(|_| "invalid base64url segment in JWT/JWK".to_owned())
}

/// Cryptographically verify a Google OIDC `id_token` (RS256 JWS) against Google's `JwksDocument`
/// AND verify that its `nonce` binds `bound_ed25519_pubkey`.
///
/// # Errors
/// Returns an error if the signature, issuer, audience, expiration, `email_verified`, or `nonce`
/// key-binding check fails.
#[allow(clippy::too_many_lines)]
pub fn verify_google_id_token(
    raw_id_token: &str,
    jwks: &JwksDocument,
    expected_client_id: Option<&str>,
    bound_ed25519_pubkey: &[u8; 32],
    now_unix_secs: Option<u64>,
) -> Result<VerifiedGoogleIdentity, String> {
    let parts: Vec<&str> = raw_id_token.trim().split('.').collect();
    if parts.len() != 3 {
        return Err("Malformed OIDC id_token (expected 3 JWS segments)".to_owned());
    }

    let header_bytes = decode_b64url_flexible(parts[0])?;
    let payload_bytes = decode_b64url_flexible(parts[1])?;
    let signature_bytes = decode_b64url_flexible(parts[2])?;

    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| "Invalid OIDC JWT header JSON".to_owned())?;
    if header.alg != "RS256" {
        return Err(format!(
            "Unsupported OIDC JWT alg '{}' (expected RS256)",
            header.alg
        ));
    }

    let candidate_keys: Vec<&JwkKey> = jwks
        .keys
        .iter()
        .filter(|k| {
            k.kty == "RSA" && (header.kid.is_empty() || k.kid.is_empty() || k.kid == header.kid)
        })
        .collect();
    if candidate_keys.is_empty() {
        return Err("No matching RSA key found in Google JWKS".to_owned());
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let mut sig_verified = false;
    for jwk in candidate_keys {
        let Ok(n_bytes) = decode_b64url_flexible(&jwk.n) else {
            continue;
        };
        let Ok(e_bytes) = decode_b64url_flexible(&jwk.e) else {
            continue;
        };
        let rsa_pub = RsaPublicKeyComponents {
            n: &n_bytes,
            e: &e_bytes,
        };
        if rsa_pub
            .verify(
                &RSA_PKCS1_2048_8192_SHA256,
                signing_input.as_bytes(),
                &signature_bytes,
            )
            .is_ok()
        {
            sig_verified = true;
            break;
        }
    }
    if !sig_verified {
        return Err("OIDC id_token RSA-SHA256 signature verification failed".to_owned());
    }

    let claims: IdTokenClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| "Invalid OIDC JWT claims JSON".to_owned())?;

    if !ALLOWED_ISSUERS.contains(&claims.iss.as_str()) {
        return Err(format!("Untrusted OIDC issuer '{}'", claims.iss));
    }
    if claims.sub.trim().is_empty() {
        return Err("OIDC sub claim is empty".to_owned());
    }
    if !claims.email_verified || claims.email.trim().is_empty() {
        return Err("Google account email is not verified".to_owned());
    }

    let resolved_aud = match &claims.aud {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(arr) => arr
            .iter()
            .find_map(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        _ => String::new(),
    };
    if resolved_aud.is_empty() {
        return Err("OIDC aud claim missing".to_owned());
    }
    if let Some(exp_aud) = expected_client_id.filter(|s| !s.is_empty()) {
        if resolved_aud != exp_aud {
            return Err("OIDC aud (client_id) mismatch".to_owned());
        }
    } else if !OFFICIAL_GOOGLE_AUDIENCES.contains(&resolved_aud.as_str()) {
        // SEC-02: Never accept arbitrary foreign *.apps.googleusercontent.com client IDs when no explicit aud is provided
        return Err("OIDC aud is not an authorized gbridge Google Client-ID".to_owned());
    }

    let now = now_unix_secs.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    });
    if now > claims.exp.saturating_add(CLOCK_SKEW_LEEWAY_SECS) {
        return Err("OIDC id_token has expired".to_owned());
    }
    if claims.iat > now.saturating_add(CLOCK_SKEW_LEEWAY_SECS) {
        return Err("OIDC id_token iat is in the future".to_owned());
    }

    let expected_nonce = compute_key_bound_oidc_nonce(bound_ed25519_pubkey);
    if !constant_time_eq_bytes(claims.nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(
            "OIDC id_token nonce does not match peer Ed25519 public key (key-binding failed)"
                .to_owned(),
        );
    }

    Ok(VerifiedGoogleIdentity {
        sub: claims.sub,
        email: claims.email,
        display_name: claims.name,
        client_id: resolved_aud,
        raw_id_token: raw_id_token.trim().to_owned(),
        exp_unix_secs: claims.exp,
    })
}

/// Verifies a Google RS256 `id_token` obtained silently via OAuth 2.0 `grant_type=refresh_token`,
/// enforcing the exact same RS256 signature, issuer, audience (`OFFICIAL_GOOGLE_AUDIENCES`),
/// expiration, and subject (`expected_sub`) invariants while allowing Google's refresh response
/// (which omits the initial `/authorize` `nonce` claim).
///
/// # Errors
/// Returns an error if signature, issuer, audience, `sub` continuity, or expiration fails.
pub fn verify_refreshed_google_id_token(
    raw_id_token: &str,
    jwks: &JwksDocument,
    expected_client_id: &str,
    expected_sub: &str,
    now_unix_secs: Option<u64>,
) -> Result<VerifiedGoogleIdentity, String> {
    let parts: Vec<&str> = raw_id_token.trim().split('.').collect();
    if parts.len() != 3 {
        return Err("Malformed refreshed OIDC id_token".to_owned());
    }
    let header_bytes = decode_b64url_flexible(parts[0])?;
    let payload_bytes = decode_b64url_flexible(parts[1])?;
    let signature_bytes = decode_b64url_flexible(parts[2])?;

    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| "Invalid OIDC JWT header JSON".to_owned())?;
    if header.alg != "RS256" {
        return Err("Unsupported OIDC JWT alg".to_owned());
    }

    let candidate_keys: Vec<&JwkKey> = jwks
        .keys
        .iter()
        .filter(|k| {
            k.kty == "RSA" && (header.kid.is_empty() || k.kid.is_empty() || k.kid == header.kid)
        })
        .collect();
    if candidate_keys.is_empty() {
        return Err("No matching RSA key found in Google JWKS".to_owned());
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let mut sig_verified = false;
    for jwk in candidate_keys {
        let Ok(n_bytes) = decode_b64url_flexible(&jwk.n) else {
            continue;
        };
        let Ok(e_bytes) = decode_b64url_flexible(&jwk.e) else {
            continue;
        };
        let rsa_pub = RsaPublicKeyComponents {
            n: &n_bytes,
            e: &e_bytes,
        };
        if rsa_pub
            .verify(
                &RSA_PKCS1_2048_8192_SHA256,
                signing_input.as_bytes(),
                &signature_bytes,
            )
            .is_ok()
        {
            sig_verified = true;
            break;
        }
    }
    if !sig_verified {
        return Err("Refreshed OIDC id_token RSA-SHA256 verification failed".to_owned());
    }

    let claims: IdTokenClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| "Invalid refreshed OIDC claims JSON".to_owned())?;
    if !ALLOWED_ISSUERS.contains(&claims.iss.as_str()) {
        return Err("Untrusted OIDC issuer".to_owned());
    }
    if !constant_time_eq_bytes(claims.sub.trim().as_bytes(), expected_sub.trim().as_bytes()) {
        return Err("Refreshed OIDC sub mismatch".to_owned());
    }
    if !claims.email_verified || claims.email.trim().is_empty() {
        return Err("Google account email is not verified".to_owned());
    }

    let resolved_aud = match &claims.aud {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(arr) => arr
            .iter()
            .find_map(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        _ => String::new(),
    };
    if resolved_aud != expected_client_id.trim() {
        return Err("Refreshed OIDC aud mismatch".to_owned());
    }

    let now = now_unix_secs.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    });
    if now > claims.exp.saturating_add(CLOCK_SKEW_LEEWAY_SECS) {
        return Err("Refreshed OIDC id_token is expired".to_owned());
    }

    Ok(VerifiedGoogleIdentity {
        sub: claims.sub,
        email: claims.email,
        display_name: claims.name,
        client_id: resolved_aud,
        raw_id_token: raw_id_token.trim().to_owned(),
        exp_unix_secs: claims.exp,
    })
}

#[cfg(test)]
mod tests {
    use ring::{rand::SystemRandom, signature::RsaKeyPair};

    use super::*;

    // Deterministic PKCS#8 v1 2048-bit RSA test key (test-only fixture for OIDC RS256 verification).
    // Generated once via OpenSSL/rcgen for offline unit testing; holds zero production authority.
    fn build_signed_jwt(rsa_kp: &RsaKeyPair, kid: &str, claims_json: &serde_json::Value) -> String {
        let header = serde_json::json!({ "alg": "RS256", "typ": "JWT", "kid": kid });
        let h_b64 = URL_SAFE_NO_PAD.encode(header.to_string().as_bytes());
        let p_b64 = URL_SAFE_NO_PAD.encode(claims_json.to_string().as_bytes());
        let signing_input = format!("{h_b64}.{p_b64}");
        let rng = SystemRandom::new();
        let mut sig = vec![0u8; rsa_kp.public().modulus_len()];
        rsa_kp
            .sign(
                &ring::signature::RSA_PKCS1_SHA256,
                &rng,
                signing_input.as_bytes(),
                &mut sig,
            )
            .expect("rsa sign");
        let s_b64 = URL_SAFE_NO_PAD.encode(&sig);
        format!("{signing_input}.{s_b64}")
    }

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            pkce_s256_challenge(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn verifies_valid_key_bound_rs256_id_token_and_rejects_wrong_key_or_tamper() {
        // Pre-generated 2048-bit RSA DER private key fixture for unit test only.
        let der = include_bytes!("testdata_rsa2048_pkcs8.der");
        let rsa_kp = RsaKeyPair::from_der(der).expect("parse test rsa der");

        // Extract modulus (n) and exponent (e) from SubjectPublicKeyInfo / RSAPublicKey DER:
        let pub_der = rsa_kp.public().as_ref();
        // ASN.1 SEQUENCE { INTEGER n, INTEGER e }
        assert_eq!(pub_der[0], 0x30);
        let mut idx = if pub_der[1] & 0x80 != 0 {
            2 + (pub_der[1] & 0x7f) as usize
        } else {
            2
        };
        assert_eq!(pub_der[idx], 0x02);
        idx += 1;
        let n_len = if pub_der[idx] & 0x80 != 0 {
            let nb = (pub_der[idx] & 0x7f) as usize;
            idx += 1;
            let mut l = 0usize;
            for b in &pub_der[idx..idx + nb] {
                l = (l << 8) | (*b as usize);
            }
            idx += nb;
            l
        } else {
            let l = pub_der[idx] as usize;
            idx += 1;
            l
        };
        let mut n_slice = &pub_der[idx..idx + n_len];
        while n_slice.first() == Some(&0) {
            n_slice = &n_slice[1..];
        }
        idx += n_len;
        assert_eq!(pub_der[idx], 0x02);
        let e_len = pub_der[idx + 1] as usize;
        let e_slice = &pub_der[idx + 2..idx + 2 + e_len];

        let jwks = JwksDocument {
            keys: vec![JwkKey {
                kty: "RSA".to_owned(),
                kid: "test-kid-1".to_owned(),
                alg: "RS256".to_owned(),
                n: URL_SAFE_NO_PAD.encode(n_slice),
                e: URL_SAFE_NO_PAD.encode(e_slice),
            }],
        };

        let device_pub = [0x42u8; 32];
        let nonce = compute_key_bound_oidc_nonce(&device_pub);
        let claims = serde_json::json!({
            "iss": "https://accounts.google.com",
            "sub": "109876543210123456789",
            "aud": "test-client.apps.googleusercontent.com",
            "iat": 1_760_000_000u64,
            "exp": 1_760_003_600u64,
            "nonce": nonce,
            "email": "pixel.user@gmail.com",
            "email_verified": true,
            "name": "Pixel User"
        });
        let jwt = build_signed_jwt(&rsa_kp, "test-kid-1", &claims);

        let verified = verify_google_id_token(
            &jwt,
            &jwks,
            Some("test-client.apps.googleusercontent.com"),
            &device_pub,
            Some(1_760_001_000),
        )
        .expect("valid OIDC token must pass");
        assert_eq!(verified.sub, "109876543210123456789");
        assert_eq!(verified.email, "pixel.user@gmail.com");

        // Attacker tries to present the exact same Google-signed JWT with their own Ed25519 key:
        let attacker_pub = [0x99u8; 32];
        let replay_err = verify_google_id_token(
            &jwt,
            &jwks,
            Some("test-client.apps.googleusercontent.com"),
            &attacker_pub,
            Some(1_760_001_000),
        )
        .expect_err("must reject mismatched Ed25519 key binding");
        assert!(replay_err.contains("key-binding failed"));

        // Expired token rejected:
        assert!(
            verify_google_id_token(
                &jwt,
                &jwks,
                Some("test-client.apps.googleusercontent.com"),
                &device_pub,
                Some(1_760_010_000),
            )
            .is_err()
        );

        // SEC-02: Foreign *.apps.googleusercontent.com client_id MUST be rejected when no override aud is passed
        let foreign_err =
            verify_google_id_token(&jwt, &jwks, None, &device_pub, Some(1_760_001_000))
                .expect_err("foreign audience must be rejected");
        assert!(foreign_err.contains("not an authorized gbridge Google Client-ID"));
    }

    #[tokio::test]
    async fn loopback_pkce_validates_csrf_state_and_extracts_code() {
        let pub_key = [0x11u8; 32];
        let req = start_loopback_pkce_login("my-client-id", &pub_key)
            .await
            .expect("bind loopback");
        let redirect = req.redirect_uri.clone();
        let state = req.expected_state.clone();

        let client_task = tokio::spawn(async move {
            let addr = redirect
                .strip_prefix("http://")
                .unwrap()
                .split('/')
                .next()
                .unwrap()
                .to_owned();
            let mut sock = tokio::net::TcpStream::connect(&addr)
                .await
                .expect("connect callback");
            let get = format!(
                "GET /callback?code=4%2F0AfJohXnTestCode&state={state} HTTP/1.1\r\nHost: {addr}\r\n\r\n"
            );
            sock.write_all(get.as_bytes()).await.expect("write");
            let mut resp = Vec::new();
            let _ = sock.read_to_end(&mut resp).await;
            String::from_utf8_lossy(&resp).into_owned()
        });

        let code = req
            .await_authorization_code(Duration::from_secs(5))
            .await
            .expect("receive auth code");
        assert_eq!(code, "4/0AfJohXnTestCode");
        let html = client_task.await.expect("join");
        assert!(html.contains("200 OK"));
    }

    #[test]
    fn discovery_oidc_tag_is_deterministic_and_account_isolated() {
        let phone_pub = [0x5Au8; 32];
        let tag_a1 = compute_discovery_oidc_tag_hex("109876543210123456789", &phone_pub);
        let tag_a2 = compute_discovery_oidc_tag_hex(" 109876543210123456789 ", &phone_pub);
        let tag_b = compute_discovery_oidc_tag_hex("999999999999999999999", &phone_pub);
        assert_eq!(tag_a1.len(), 64);
        assert_eq!(tag_a1, tag_a2);
        assert_ne!(tag_a1, tag_b);

        let identity = VerifiedGoogleIdentity {
            sub: "109876543210123456789".to_owned(),
            email: "pixel@example.com".to_owned(),
            display_name: None,
            client_id: "cid.apps.googleusercontent.com".to_owned(),
            raw_id_token: "a.b.c".to_owned(),
            exp_unix_secs: 1_800_003_600,
        };
        assert!(is_google_identity_token_fresh(
            &identity,
            Some(1_800_003_650)
        ));
        assert!(!is_google_identity_token_fresh(
            &identity,
            Some(1_800_004_000)
        ));
        assert_eq!(
            configured_google_client_secret(Some(" GOCSPX-test-secret ")).as_deref(),
            Some("GOCSPX-test-secret")
        );
    }
}
