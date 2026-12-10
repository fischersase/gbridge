//! GDPR / TDDDG § 25 strict Opt-In Telemetry & Headhunter-compatible Feedback client (`v6.0.0`).
//!
//! Security & Privacy Invariants:
//! - `analytics_opt_in` defaults to `false` (unchecked by default).
//! - While `analytics_opt_in == false`, `cohort_id` is `None` and ZERO network bytes are ever sent
//!   to any telemetry endpoint.
//! - Only whitelisted event names and non-PII scalar metrics are accepted; arbitrary strings such
//!   as clipboard contents, typed text, filenames, IPs, or emails are structurally rejected.

use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STD};
use gbridge_crypto::{OsKeyringStore, SecretStore};
use ring::digest::{Context as DigestContext, SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

pub const CURRENT_POLICY_VERSION: &str = "2026-12-09";
const PRIVACY_CONSENT_ACCOUNT: &str = "privacy_consent_v1";
const OFFLINE_FEEDBACK_KEY_ACCOUNT: &str = "offline_feedback_queue_key_v1";
const OFFLINE_FEEDBACK_AAD: &[u8] = b"gbridge-offline-feedback-aes256gcm-v1";
const MAX_FEEDBACK_CHARS: usize = 4000;
const MAX_FEEDBACK_ATTACHMENTS: usize = 3;
const MAX_ATTACHMENT_BYTES: usize = 5 * 1024 * 1024;

pub const ALLOWED_UI_EVENTS: &[&str] = &[
    "app_started",
    "consent_updated",
    "onboarding_google_signin_clicked",
    "onboarding_google_signin_completed",
    "onboarding_manual_wifi_opened",
    "phone_paired_zero_click",
    "phone_paired_manual",
    "app_tile_launched",
    "stream_first_frame",
    "stream_fps_mode",
    "copy_app_text_clicked",
    "screenshot_synced",
    "drive_opened",
    "phone_locked_from_pc",
    "feedback_modal_opened",
    "feedback_submitted",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPrivacyConsent {
    pub legal_accepted: bool,
    pub legal_accepted_unix_ms: Option<i64>,
    pub policy_version: String,
    pub analytics_opt_in: bool,
    pub cohort_id: Option<String>,
}

impl Default for StoredPrivacyConsent {
    fn default() -> Self {
        Self {
            legal_accepted: false,
            legal_accepted_unix_ms: None,
            policy_version: CURRENT_POLICY_VERSION.to_owned(),
            analytics_opt_in: false,
            cohort_id: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UiPrivacyConsentStatus {
    pub legal_accepted: bool,
    pub policy_version: String,
    pub analytics_opt_in: bool,
    pub cohort_id: Option<String>,
    pub legal_base_url: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiFeedbackAttachmentInput {
    pub filename: String,
    #[serde(alias = "mime_type")]
    pub mime_type: String,
    #[serde(alias = "data_base64")]
    pub data_base64: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiFeedbackSubmitInput {
    pub kind: String,
    pub message: String,
    pub route: Option<String>,
    #[serde(alias = "force_submit")]
    pub force_submit: Option<bool>,
    pub attachments: Option<Vec<UiFeedbackAttachmentInput>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiFeedbackSubmitResult {
    pub status: &'static str,
    pub queued_offline: bool,
    pub reason: Option<String>,
    pub reference_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OutboundFeedbackPayload {
    kind: String,
    message: String,
    route: String,
    platform: String,
    #[serde(rename = "appVersion")]
    app_version: String,
    locale: String,
    #[serde(rename = "forceSubmit")]
    force_submit: bool,
    #[serde(rename = "reporterEmail")]
    reporter_email: Option<String>,
    attachments: Vec<OutboundAttachment>,
    #[serde(rename = "clientContext")]
    client_context: OutboundClientContext,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OutboundAttachment {
    filename: String,
    #[serde(rename = "mimeType")]
    mime_type: String,
    #[serde(rename = "dataBase64")]
    data_base64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OutboundClientContext {
    os: String,
    arch: String,
    #[serde(rename = "pairedPeers")]
    paired_peers: usize,
    #[serde(rename = "streamActive")]
    stream_active: bool,
}

#[derive(Debug, Deserialize)]
struct ServerFeedbackResponse {
    status: Option<String>,
    reason: Option<String>,
    #[serde(rename = "feedbackId")]
    feedback_id: Option<u64>,
}

static CONSENT_CACHE: Mutex<Option<StoredPrivacyConsent>> = Mutex::new(None);

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

const DEFAULT_CONTROL_PLANE_URL: &str = "https://gbridge.tailc7b22c.ts.net";

pub fn configured_control_plane_base_url() -> Option<String> {
    let raw = std::env::var("GBRIDGE_CONTROL_PLANE_URL")
        .ok()
        .or_else(|| option_env!("GBRIDGE_CONTROL_PLANE_URL").map(str::to_owned))
        .unwrap_or_else(|| DEFAULT_CONTROL_PLANE_URL.to_owned());
    let clean = raw.trim().trim_end_matches('/');
    if clean.starts_with("https://")
        || clean.starts_with("http://127.0.0.1:")
        || clean.starts_with("http://localhost:")
    {
        Some(clean.to_owned())
    } else {
        None
    }
}

pub fn public_legal_base_url() -> String {
    configured_control_plane_base_url().unwrap_or_else(|| DEFAULT_CONTROL_PLANE_URL.to_owned())
}

fn generate_cohort_id_hex() -> Option<String> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes).ok()?;
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Some(out)
}

pub fn load_privacy_consent() -> StoredPrivacyConsent {
    if let Ok(guard) = CONSENT_CACHE.lock()
        && let Some(cached) = guard.as_ref()
    {
        return cached.clone();
    }
    let store = OsKeyringStore::default();
    let loaded = store
        .get_secret(PRIVACY_CONSENT_ACCOUNT)
        .ok()
        .flatten()
        .and_then(|b| serde_json::from_slice::<StoredPrivacyConsent>(&b).ok())
        .unwrap_or_default();
    if let Ok(mut guard) = CONSENT_CACHE.lock() {
        *guard = Some(loaded.clone());
    }
    loaded
}

fn persist_privacy_consent(next: &StoredPrivacyConsent) {
    let store = OsKeyringStore::default();
    if let Ok(bytes) = serde_json::to_vec(next) {
        let _ = store.set_secret(PRIVACY_CONSENT_ACCOUNT, &bytes);
    }
    if let Ok(mut guard) = CONSENT_CACHE.lock() {
        *guard = Some(next.clone());
    }
}

pub fn to_ui_consent_status(record: &StoredPrivacyConsent) -> UiPrivacyConsentStatus {
    UiPrivacyConsentStatus {
        legal_accepted: record.legal_accepted && record.policy_version == CURRENT_POLICY_VERSION,
        policy_version: record.policy_version.clone(),
        analytics_opt_in: record.analytics_opt_in,
        cohort_id: if record.analytics_opt_in {
            record.cohort_id.clone()
        } else {
            None
        },
        legal_base_url: public_legal_base_url(),
    }
}

pub fn update_privacy_consent(
    legal_accepted: bool,
    analytics_opt_in: bool,
) -> UiPrivacyConsentStatus {
    let prev = load_privacy_consent();
    let effective_opt_in = legal_accepted && analytics_opt_in;
    let cohort_id = if effective_opt_in {
        prev.cohort_id.or_else(generate_cohort_id_hex)
    } else {
        None
    };
    let next = StoredPrivacyConsent {
        legal_accepted,
        legal_accepted_unix_ms: if legal_accepted {
            prev.legal_accepted_unix_ms.or_else(|| Some(now_unix_ms()))
        } else {
            None
        },
        policy_version: CURRENT_POLICY_VERSION.to_owned(),
        analytics_opt_in: effective_opt_in,
        cohort_id,
    };
    persist_privacy_consent(&next);
    to_ui_consent_status(&next)
}

fn shared_http_client() -> Option<&'static reqwest::Client> {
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
}

/// GDPR Art. 17 self-service erasure: revokes opt-in locally, wipes `cohort_id`, and requests
/// immediate server-side deletion of all events associated with the prior `cohort_id`.
pub async fn erase_diagnostic_data() -> UiPrivacyConsentStatus {
    let prev = load_privacy_consent();
    let old_cohort = prev.cohort_id.clone();
    let next = StoredPrivacyConsent {
        legal_accepted: prev.legal_accepted,
        legal_accepted_unix_ms: prev.legal_accepted_unix_ms,
        policy_version: prev.policy_version,
        analytics_opt_in: false,
        cohort_id: None,
    };
    persist_privacy_consent(&next);

    if let (Some(base), Some(cid)) = (configured_control_plane_base_url(), old_cohort)
        && let Some(client) = shared_http_client()
    {
        let _ = client
            .delete(format!("{base}/api/v1/telemetry/cohort/{cid}"))
            .timeout(Duration::from_secs(5))
            .send()
            .await;
    }

    to_ui_consent_status(&next)
}

/// Strictly opt-in telemetry emitter. Returns `false` and sends ZERO bytes if opted out or if the
/// event name is not on `ALLOWED_UI_EVENTS`.
pub fn spawn_opt_in_telemetry_event(
    rt: &tokio::runtime::Handle,
    event_name: &str,
    numeric_metric_ms: Option<u32>,
    mode_tag: Option<&str>,
    app_version: &str,
) -> bool {
    if !ALLOWED_UI_EVENTS.contains(&event_name) {
        return false;
    }
    let consent = load_privacy_consent();
    if !consent.legal_accepted || !consent.analytics_opt_in {
        return false;
    }
    let Some(cohort_id) = consent.cohort_id else {
        return false;
    };
    let Some(base) = configured_control_plane_base_url() else {
        return false;
    };

    let safe_mode = mode_tag
        .map(|m| {
            m.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .take(24)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty());

    let payload = serde_json::json!({
        "optInConfirmed": true,
        "cohortId": cohort_id,
        "platform": if cfg!(windows) { "windows" } else { "linux" },
        "appVersion": app_version,
        "events": [
            {
                "eventName": event_name,
                "occurredUnixMs": now_unix_ms(),
                "durationMs": numeric_metric_ms,
                "modeTag": safe_mode,
            }
        ]
    });

    let ev_owned = event_name.to_owned();
    rt.spawn(async move {
        let _ = ev_owned;
        if let Some(client) = shared_http_client() {
            let _ = client
                .post(format!("{base}/api/v1/telemetry/batch"))
                .timeout(Duration::from_secs(4))
                .json(&payload)
                .send()
                .await;
        }
    });
    true
}

fn detect_verified_attachment_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && bytes[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some("image/png");
    }
    if bytes.len() >= 3 && bytes[..3] == [0xFF, 0xD8, 0xFF] {
        return Some("image/jpeg");
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

/// Local mirror of the Headhunter gibberish detector so even offline-queued feedback benefits from
/// interactive user confirmation (`"Trotzdem übertragen"`).
pub fn looks_like_gibberish_feedback(msg: &str) -> Option<&'static str> {
    let trimmed = msg.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() < 8 {
        return Some("Your message is very short — would you like to send it anyway?");
    }
    let alpha: Vec<char> = chars
        .iter()
        .copied()
        .filter(|c| c.is_alphabetic())
        .collect();
    if alpha.len() < 5 {
        return Some(
            "Your feedback contains very little text — send it to the engineering team anyway?",
        );
    }
    let vowels = alpha
        .iter()
        .filter(|c| {
            matches!(
                c.to_ascii_lowercase(),
                'a' | 'e' | 'i' | 'o' | 'u' | 'y' | 'ä' | 'ö' | 'ü'
            )
        })
        .count();
    let ratio = (vowels as f64) / (alpha.len() as f64);
    if !(0.13..=0.82).contains(&ratio) {
        return Some(
            "This message looks unusual (typo or key test?) — send it to the team anyway?",
        );
    }
    let mut run = 1usize;
    for idx in 1..chars.len() {
        if chars[idx].eq_ignore_ascii_case(&chars[idx - 1]) {
            run += 1;
            if run >= 6 {
                return Some(
                    "This message contains many repeated characters — send it to the team anyway?",
                );
            }
        } else {
            run = 1;
        }
    }
    None
}

fn compute_device_rate_key(device_id: &str) -> String {
    let mut ctx = DigestContext::new(&SHA256);
    ctx.update(b"gbridge-feedback-device-v1:");
    ctx.update(device_id.as_bytes());
    let digest = ctx.finish();
    let mut hex = String::with_capacity(64);
    for b in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn load_or_create_offline_feedback_key() -> Option<[u8; 32]> {
    let store = OsKeyringStore::default();
    if let Ok(Some(existing)) = store.get_secret(OFFLINE_FEEDBACK_KEY_ACCOUNT)
        && existing.len() == 32
    {
        let mut out = [0u8; 32];
        out.copy_from_slice(&existing);
        return Some(out);
    }
    let rng = SystemRandom::new();
    let mut fresh = [0u8; 32];
    rng.fill(&mut fresh).ok()?;
    store
        .set_secret(OFFLINE_FEEDBACK_KEY_ACCOUNT, &fresh)
        .ok()?;
    Some(fresh)
}

fn enqueue_encrypted_offline_feedback(app_data_dir: &PathBuf, item: &OutboundFeedbackPayload) {
    let path = app_data_dir.join("pending-feedback.enc");
    let Some(raw_key) = load_or_create_offline_feedback_key() else {
        return;
    };
    let mut existing: Vec<OutboundFeedbackPayload> = std::fs::read(&path)
        .ok()
        .and_then(|blob| {
            if blob.len() <= 28 {
                return None;
            }
            let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &raw_key).ok()?;
            let key = ring::aead::LessSafeKey::new(unbound);
            let mut iv = [0u8; 12];
            iv.copy_from_slice(&blob[..12]);
            let mut ct = blob[12..].to_vec();
            let plain = key
                .open_in_place(
                    ring::aead::Nonce::assume_unique_for_key(iv),
                    ring::aead::Aad::from(OFFLINE_FEEDBACK_AAD),
                    &mut ct,
                )
                .ok()?;
            serde_json::from_slice(plain).ok()
        })
        .unwrap_or_default();

    if existing.len() >= 10 {
        existing.remove(0);
    }
    existing.push(item.clone());

    let Ok(mut plain) = serde_json::to_vec(&existing) else {
        return;
    };
    let rng = SystemRandom::new();
    let mut iv = [0u8; 12];
    if rng.fill(&mut iv).is_err() {
        return;
    }
    let Ok(unbound) = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &raw_key) else {
        return;
    };
    let key = ring::aead::LessSafeKey::new(unbound);
    if key
        .seal_in_place_append_tag(
            ring::aead::Nonce::assume_unique_for_key(iv),
            ring::aead::Aad::from(OFFLINE_FEEDBACK_AAD),
            &mut plain,
        )
        .is_err()
    {
        return;
    }
    let _ = std::fs::create_dir_all(app_data_dir);
    let mut out = Vec::with_capacity(12 + plain.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&plain);
    let _ = std::fs::write(path, out);
}

pub async fn submit_user_feedback(
    app_data_dir: PathBuf,
    device_id: String,
    app_version: String,
    reporter_email: Option<String>,
    paired_peers: usize,
    stream_active: bool,
    input: UiFeedbackSubmitInput,
) -> Result<UiFeedbackSubmitResult, String> {
    let kind = match input.kind.trim().to_ascii_lowercase().as_str() {
        "bug" | "fehler" => "bug",
        "idea" | "idee" => "idea",
        "other" | "sonstiges" => "other",
        _ => {
            return Err("Invalid category (please select Bug, Idea, or Other).".to_owned());
        }
    };

    let msg = input.message.trim().to_owned();
    let char_count = msg.chars().count();
    if char_count == 0 {
        return Err("Please enter a brief description.".to_owned());
    }
    if char_count > MAX_FEEDBACK_CHARS {
        return Err(format!(
            "Message is too long ({char_count} / {MAX_FEEDBACK_CHARS} characters)."
        ));
    }

    let raw_attachments = input.attachments.unwrap_or_default();
    if raw_attachments.len() > MAX_FEEDBACK_ATTACHMENTS {
        return Err(format!(
            "Maximum {MAX_FEEDBACK_ATTACHMENTS} screenshots allowed per submission."
        ));
    }

    // Decode and verify base64 screenshots on a dedicated blocking worker thread so multi-megabyte
    // buffers never reside inside the async state machine across `.await` points.
    let verified_attachments =
        tokio::task::spawn_blocking(move || -> Result<Vec<OutboundAttachment>, String> {
            let mut verified = Vec::with_capacity(raw_attachments.len());
            for (idx, att) in raw_attachments.into_iter().enumerate() {
                let clean_b64 = att
                    .data_base64
                    .split_once(',')
                    .map(|(_, b)| b)
                    .unwrap_or(att.data_base64.as_str())
                    .trim();
                let bytes = BASE64_STD
                    .decode(clean_b64)
                    .map_err(|_| format!("Attachment #{} could not be decoded.", idx + 1))?;
                if bytes.is_empty() || bytes.len() > MAX_ATTACHMENT_BYTES {
                    return Err(format!("Attachment #{} exceeds the 5 MB limit.", idx + 1));
                }
                let Some(verified_mime) = detect_verified_attachment_mime(&bytes) else {
                    return Err(format!(
                        "Attachment #{}: only genuine PNG, JPEG, or WEBP images are allowed.",
                        idx + 1
                    ));
                };
                let _ = att.mime_type;
                let safe_name: String = att
                    .filename
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                    .take(64)
                    .collect();
                verified.push(OutboundAttachment {
                    filename: if safe_name.is_empty() {
                        format!("screenshot-{}.png", idx + 1)
                    } else {
                        safe_name
                    },
                    mime_type: verified_mime.to_owned(),
                    data_base64: BASE64_STD.encode(&bytes),
                });
            }
            Ok(verified)
        })
        .await
        .map_err(|e| format!("Attachment processing failed: {e}"))??;

    let force_submit = input.force_submit.unwrap_or(false);
    if !force_submit && let Some(reason) = looks_like_gibberish_feedback(&msg) {
        return Ok(UiFeedbackSubmitResult {
            status: "needs_confirmation",
            queued_offline: false,
            reason: Some(reason.to_owned()),
            reference_code: None,
        });
    }

    let payload = OutboundFeedbackPayload {
        kind: kind.to_owned(),
        message: msg,
        route: input.route.unwrap_or_else(|| "/launcher".to_owned()),
        platform: if cfg!(windows) {
            "windows".to_owned()
        } else {
            "linux".to_owned()
        },
        app_version,
        locale: "en".to_owned(),
        force_submit,
        reporter_email,
        attachments: verified_attachments,
        client_context: OutboundClientContext {
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            paired_peers,
            stream_active,
        },
    };

    let device_key = compute_device_rate_key(&device_id);
    if let Some(base) = configured_control_plane_base_url()
        && let Some(client) = shared_http_client()
    {
        match client
            .post(format!("{base}/api/v1/feedback"))
            .timeout(Duration::from_secs(10))
            .header("X-Gbridge-Device-Key", &device_key)
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) => {
                let status_code = resp.status();
                if status_code.is_success() {
                    let parsed: ServerFeedbackResponse =
                        resp.json().await.unwrap_or(ServerFeedbackResponse {
                            status: Some("accepted".to_owned()),
                            reason: None,
                            feedback_id: None,
                        });
                    if parsed.status.as_deref() == Some("needs_confirmation") {
                        return Ok(UiFeedbackSubmitResult {
                            status: "needs_confirmation",
                            queued_offline: false,
                            reason: parsed.reason,
                            reference_code: None,
                        });
                    }
                    return Ok(UiFeedbackSubmitResult {
                        status: "accepted",
                        queued_offline: false,
                        reason: None,
                        reference_code: parsed.feedback_id.map(|id| format!("FB-{id}")),
                    });
                }
                if status_code.as_u16() == 429 {
                    return Err(
                        "Too many feedback submissions in a short window — please wait a moment."
                            .to_owned(),
                    );
                }
                if status_code.is_client_error() {
                    let txt = resp.text().await.unwrap_or_default();
                    return Err(if txt.is_empty() {
                        format!("Feedback rejected (HTTP {status_code}).")
                    } else {
                        format!("Feedback rejected: {txt}")
                    });
                }
            }
            Err(_) => {
                // Control plane temporarily unreachable — fall through to encrypted offline queue.
            }
        }
    }

    let _ = tokio::task::spawn_blocking(move || {
        enqueue_encrypted_offline_feedback(&app_data_dir, &payload);
    })
    .await;
    Ok(UiFeedbackSubmitResult {
        status: "accepted",
        queued_offline: true,
        reason: None,
        reference_code: Some("QUEUE-AES256".to_owned()),
    })
}
