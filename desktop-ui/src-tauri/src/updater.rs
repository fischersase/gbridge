//! GitHub Releases auto-update checker and SHA-256 verified installer launcher (`v6.5.0`),
//! matching Aura's update security & UX model (`fischersase/gbridge`).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use ring::digest::{Context as DigestContext, SHA256};
use serde::{Deserialize, Serialize};

pub const GITHUB_REPO: &str = "fischersase/gbridge";
const API_LATEST_URL: &str = "https://api.github.com/repos/fischersase/gbridge/releases/latest";

const ALLOWED_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub update_available: bool,
    pub skipped: bool,
    pub current_version: String,
    pub latest_version: String,
    pub tag: String,
    pub name: String,
    pub notes: String,
    pub published_at: String,
    pub release_url: String,
    pub asset_name: String,
    pub download_url: String,
    pub sums_url: String,
    pub size_bytes: u64,
    pub platform: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpdateProgress {
    pub active: bool,
    pub stage: String,
    pub received: u64,
    pub total: u64,
    pub percent: u8,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInstallResult {
    pub ok: bool,
    pub verified: bool,
    pub file_path: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct UpdatePrefs {
    skipped_version: String,
}

#[derive(Debug, Default)]
pub struct UpdaterState {
    pub pending: Mutex<Option<UpdateInfo>>,
    pub progress: Arc<Mutex<UpdateProgress>>,
}

#[derive(Debug, Deserialize)]
struct GhRelease {
    tag_name: Option<String>,
    name: Option<String>,
    body: Option<String>,
    published_at: Option<String>,
    html_url: Option<String>,
    assets: Option<Vec<GhAsset>>,
}

#[derive(Debug, Deserialize)]
struct GhAsset {
    name: Option<String>,
    browser_download_url: Option<String>,
    size: Option<u64>,
}

fn shared_http_client() -> Result<&'static reqwest::Client, String> {
    static CLIENT: OnceLock<Option<reqwest::Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            gbridge_crypto::install_default_crypto_provider();
            reqwest::Client::builder()
                .timeout(Duration::from_secs(120))
                .connect_timeout(Duration::from_secs(12))
                .build()
                .ok()
        })
        .as_ref()
        .ok_or_else(|| "Failed to initialize HTTPS client for updater.".to_owned())
}

fn prefs_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|p| p.join("gbridge").join("update-prefs.json"))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|p| p.join("gbridge").join("update-prefs.json"))
    }
}

pub fn load_skipped_version() -> String {
    let Some(path) = prefs_path() else {
        return String::new();
    };
    let Ok(raw) = fs::read_to_string(path) else {
        return String::new();
    };
    serde_json::from_str::<UpdatePrefs>(&raw)
        .map(|p| p.skipped_version)
        .unwrap_or_default()
}

pub fn save_skipped_version(version: &str) {
    let Some(path) = prefs_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let clean = version.trim().trim_start_matches(['v', 'V']).to_owned();
    let prefs = UpdatePrefs {
        skipped_version: clean,
    };
    if let Ok(json) = serde_json::to_string_pretty(&prefs) {
        let _ = fs::write(path, json);
    }
}

/// Compares two semantic version strings (e.g. `"6.4.1"` vs `"6.5.0"`).
/// Returns `1` if `a > b`, `-1` if `a < b`, `0` if equal.
#[must_use]
pub fn compare_versions(a: &str, b: &str) -> i8 {
    let parse = |v: &str| -> Vec<u64> {
        v.trim()
            .trim_start_matches(['v', 'V'])
            .split('-')
            .next()
            .unwrap_or("")
            .split('.')
            .map(|part| part.parse::<u64>().unwrap_or(0))
            .collect()
    };
    let pa = parse(a);
    let pb = parse(b);
    let len = pa.len().max(pb.len()).max(3);
    for idx in 0..len {
        let x = pa.get(idx).copied().unwrap_or(0);
        let y = pb.get(idx).copied().unwrap_or(0);
        if x > y {
            return 1;
        }
        if x < y {
            return -1;
        }
    }
    0
}

/// Strictly allows HTTPS URLs hosted on official GitHub Releases domains only.
#[must_use]
pub fn is_allowed_download_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return false;
    };
    let host_port = rest.split('/').next().unwrap_or("");
    let host = host_port
        .split('@')
        .next_back()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    ALLOWED_HOSTS.contains(&host.as_str())
}

/// Parses a `SHA256SUMS` file and returns the expected 64-hex lowercase digest for `filename`.
#[must_use]
pub fn parse_expected_sha256(content: &str, filename: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(rest) = parts.next() else {
            continue;
        };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let target_name = rest.trim().trim_start_matches('*');
        let base = Path::new(target_name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(target_name);
        if base == filename {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn current_platform_name() -> &'static str {
    #[cfg(windows)]
    {
        "win32"
    }
    #[cfg(target_os = "linux")]
    {
        "linux"
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        "other"
    }
}

pub async fn check_for_update(current_version: &str) -> Result<UpdateInfo, String> {
    let client = shared_http_client()?;
    let clean_cur = current_version
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_owned();
    let resp = client
        .get(API_LATEST_URL)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", format!("gbridge/{clean_cur}"))
        .send()
        .await
        .map_err(|e| format!("GitHub update check failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!(
            "GitHub update check failed (HTTP {}).",
            resp.status().as_u16()
        ));
    }

    let rel: GhRelease = resp
        .json()
        .await
        .map_err(|e| format!("Invalid GitHub release payload: {e}"))?;

    let tag = rel.tag_name.unwrap_or_default().trim().to_owned();
    let latest_version = tag.trim_start_matches(['v', 'V']).to_owned();
    let skipped_ver = load_skipped_version();
    let update_available =
        !latest_version.is_empty() && compare_versions(&latest_version, &clean_cur) > 0;
    let skipped = !skipped_ver.is_empty() && compare_versions(&latest_version, &skipped_ver) == 0;

    let platform = current_platform_name();
    let assets = rel.assets.unwrap_or_default();
    let want_asset = if platform == "win32" {
        "gbridge-Setup.exe".to_owned()
    } else {
        format!("gbridge_{latest_version}_amd64.deb")
    };

    let matched_asset = assets.iter().find(|a| {
        a.name.as_deref().is_some_and(|n| {
            n == want_asset
                || (platform != "win32" && n.starts_with("gbridge_") && n.ends_with("_amd64.deb"))
        })
    });
    let sums_asset = assets
        .iter()
        .find(|a| a.name.as_deref() == Some("SHA256SUMS"));

    let download_url = matched_asset
        .and_then(|a| a.browser_download_url.as_deref())
        .filter(|u| is_allowed_download_url(u))
        .unwrap_or("")
        .to_owned();
    let sums_url = sums_asset
        .and_then(|a| a.browser_download_url.as_deref())
        .filter(|u| is_allowed_download_url(u))
        .unwrap_or("")
        .to_owned();
    let asset_name = matched_asset
        .and_then(|a| a.name.clone())
        .unwrap_or(want_asset);
    let size_bytes = matched_asset.and_then(|a| a.size).unwrap_or(0);

    let release_url = rel
        .html_url
        .filter(|u| is_allowed_download_url(u))
        .unwrap_or_else(|| format!("https://github.com/{GITHUB_REPO}/releases/latest"));

    Ok(UpdateInfo {
        update_available,
        skipped,
        current_version: clean_cur,
        latest_version: latest_version.clone(),
        tag: tag.clone(),
        name: rel
            .name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("gbridge v{latest_version}")),
        notes: rel.body.unwrap_or_default().trim().to_owned(),
        published_at: rel.published_at.unwrap_or_default(),
        release_url,
        asset_name,
        download_url,
        sums_url,
        size_bytes,
        platform: platform.to_owned(),
    })
}

fn update_progress(
    progress: &Arc<Mutex<UpdateProgress>>,
    active: bool,
    stage: &str,
    received: u64,
    total: u64,
    error: Option<String>,
) {
    let percent = if let Some(pct) = received.saturating_mul(100).checked_div(total) {
        u8::try_from(pct.min(100)).unwrap_or(100)
    } else if stage == "verify" || stage == "launching" {
        100
    } else {
        0
    };
    if let Ok(mut g) = progress.lock() {
        g.active = active;
        g.stage = stage.to_owned();
        g.received = received;
        g.total = total;
        g.percent = percent;
        g.error = error;
    }
}

pub async fn download_and_verify(
    info: &UpdateInfo,
    progress: &Arc<Mutex<UpdateProgress>>,
) -> Result<(PathBuf, bool), String> {
    if !is_allowed_download_url(&info.download_url) {
        return Err("Download URL is not on GitHub Releases.".to_owned());
    }

    let safe_ver: String = info
        .latest_version
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    let safe_ver = if safe_ver.is_empty() {
        "latest".to_owned()
    } else {
        safe_ver
    };

    let safe_name = if info.asset_name == "gbridge-Setup.exe"
        || (info.asset_name.starts_with("gbridge_")
            && info.asset_name.ends_with("_amd64.deb")
            && !info.asset_name.contains(['/', '\\']))
    {
        info.asset_name.clone()
    } else {
        "gbridge-Setup.exe".to_owned()
    };

    let dir = std::env::temp_dir().join(format!("gbridge-update-{safe_ver}"));
    fs::create_dir_all(&dir).map_err(|e| format!("Could not create temp update dir: {e}"))?;
    let target = dir.join(&safe_name);

    update_progress(progress, true, "download", 0, info.size_bytes, None);

    let client = shared_http_client()?;
    let mut resp = client
        .get(&info.download_url)
        .header("User-Agent", format!("gbridge/{safe_ver}"))
        .send()
        .await
        .map_err(|e| format!("Download failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!(
            "Download failed (HTTP {}).",
            resp.status().as_u16()
        ));
    }
    if !is_allowed_download_url(resp.url().as_str()) {
        return Err("Blocked redirect to untrusted download host.".to_owned());
    }

    let total = resp.content_length().unwrap_or(info.size_bytes);
    let mut out =
        fs::File::create(&target).map_err(|e| format!("Failed to create installer file: {e}"))?;
    let mut hasher = DigestContext::new(&SHA256);
    let mut received: u64 = 0;

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Download stream interrupted: {e}"))?
    {
        if let Err(e) = out.write_all(&chunk) {
            drop(out);
            let _ = fs::remove_file(&target);
            return Err(format!("Failed writing installer file: {e}"));
        }
        hasher.update(&chunk);
        received = received.saturating_add(u64::try_from(chunk.len()).unwrap_or(0));
        update_progress(progress, true, "download", received, total, None);
    }
    out.flush()
        .map_err(|e| format!("Failed flushing installer file: {e}"))?;
    drop(out);

    let digest = hasher.finish();
    let actual_sha: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();

    let mut verified = false;
    if !info.sums_url.is_empty() && is_allowed_download_url(&info.sums_url) {
        update_progress(progress, true, "verify", received, total, None);
        if let Ok(s_resp) = client
            .get(&info.sums_url)
            .header("User-Agent", format!("gbridge/{safe_ver}"))
            .send()
            .await
            && s_resp.status().is_success()
            && is_allowed_download_url(s_resp.url().as_str())
            && let Ok(text) = s_resp.text().await
            && let Some(expected) = parse_expected_sha256(&text, &safe_name)
        {
            if expected != actual_sha {
                let _ = fs::remove_file(&target);
                return Err(
                    "SHA-256 checksum mismatch against SHA256SUMS — file was discarded.".to_owned(),
                );
            }
            verified = true;
        }
    }

    update_progress(progress, true, "launching", received, total, None);
    Ok((target, verified))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_versions_correctly() {
        assert_eq!(compare_versions("6.5.0", "6.4.1"), 1);
        assert_eq!(compare_versions("v6.4.1", "6.4.1"), 0);
        assert_eq!(compare_versions("6.4.0", "6.4.1"), -1);
        assert_eq!(compare_versions("7.0.0", "6.9.9"), 1);
    }

    #[test]
    fn allows_only_official_github_release_hosts() {
        assert!(is_allowed_download_url(
            "https://github.com/fischersase/gbridge/releases/download/v6.5.0/gbridge-Setup.exe"
        ));
        assert!(is_allowed_download_url(
            "https://objects.githubusercontent.com/github-production-release-asset-123/file"
        ));
        assert!(!is_allowed_download_url(
            "http://github.com/fischersase/gbridge/releases/download/v6.5.0/gbridge-Setup.exe"
        ));
        assert!(!is_allowed_download_url(
            "https://evil.example.com/gbridge-Setup.exe"
        ));
        assert!(!is_allowed_download_url(
            "https://github.com.evil.com/gbridge-Setup.exe"
        ));
    }

    #[test]
    fn parses_expected_sha256_entry() {
        let sums = "\
afb69260e63c16c0f2a9b4c14502046331f92d873dd9b9fb5237b7de877622c4  gbridge-Setup.exe
031f0816ad266d2eae17c600a64b5d5bed007d3b436467c03809e1a86b0d857e *dist/gbridge-companion.apk
";
        assert_eq!(
            parse_expected_sha256(sums, "gbridge-Setup.exe").as_deref(),
            Some("afb69260e63c16c0f2a9b4c14502046331f92d873dd9b9fb5237b7de877622c4")
        );
        assert_eq!(
            parse_expected_sha256(sums, "gbridge-companion.apk").as_deref(),
            Some("031f0816ad266d2eae17c600a64b5d5bed007d3b436467c03809e1a86b0d857e")
        );
        assert_eq!(parse_expected_sha256(sums, "missing.exe"), None);
    }
}
