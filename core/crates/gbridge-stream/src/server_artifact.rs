//! Pinned Apache-2.0 `scrcpy-server` artifact verifier and safe ADB-over-TLS launch argv builder
//! (`ADR-0004`, `NFR-SEC-007`).

use ring::digest;

use crate::catalog::validate_package_name;
use crate::error::StreamError;
use crate::session::VideoCodecDto;

/// Ephemeral remote path where the pinned device-side server JAR is pushed and cleaned up on exit.
pub const EPHEMERAL_REMOTE_SERVER_PATH: &str = "/data/local/tmp/gbridge-stream-server.jar";

/// Legacy unencrypted TCP ADB port forbidden by `NFR-SEC-007`.
pub const FORBIDDEN_INSECURE_ADB_PORT: u16 = 5555;

/// Descriptor of a pinned Apache-2.0 `scrcpy-server` release verified before push (`ADR-0004`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedServerArtifact {
    pub version: String,
    pub sha256_hex: String,
    pub remote_path: String,
}

/// Verify raw `scrcpy-server` JAR bytes against an expected lowercase 64-char SHA-256 hex digest.
///
/// # Errors
/// Returns [`StreamError::ArtifactChecksumMismatch`] if the digest does not match.
pub fn verify_server_artifact_bytes(
    bytes: &[u8],
    expected_sha256_hex: &str,
) -> Result<(), StreamError> {
    let expected = decode_sha256_hex(expected_sha256_hex)?;
    let actual = digest::digest(&digest::SHA256, bytes);
    let actual_bytes = actual.as_ref();
    if actual_bytes.len() != expected.len() {
        return Err(StreamError::ArtifactChecksumMismatch);
    }
    let diff = actual_bytes
        .iter()
        .zip(expected.iter())
        .fold(0u8, |acc, (&a, &b)| acc | (a ^ b));
    if diff == 0 {
        Ok(())
    } else {
        Err(StreamError::ArtifactChecksumMismatch)
    }
}

/// Launch parameters for starting an ephemeral `scrcpy-server` virtual display over ADB-over-TLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralLaunchSpec<'a> {
    pub adb_serial: &'a str,
    pub package_name: Option<&'a str>,
    pub width_px: u32,
    pub height_px: u32,
    pub dpi: u32,
    pub codec: VideoCodecDto,
    pub max_fps: u32,
    pub bitrate_kbps: u32,
    pub audio_enabled: bool,
}

/// Build a safe, non-shell `adb` argument vector to launch an isolated virtual display app window
/// over authenticated ADB-over-TLS (`ADR-0004`, `FR-STREAM-002`, `NFR-SEC-007`).
///
/// # Errors
/// Returns [`StreamError::InsecureAdbForbidden`] if the serial targets port `5555`, or
/// [`StreamError::InvalidPackageName`] if `package_name` is invalid.
pub fn build_ephemeral_launch_argv(
    spec: &EphemeralLaunchSpec<'_>,
) -> Result<Vec<String>, StreamError> {
    let serial = spec.adb_serial.trim();
    if serial.is_empty() {
        return Err(StreamError::InvalidGeometry(
            "ADB TLS serial must not be empty".to_owned(),
        ));
    }
    if let Some((_, port_str)) = serial.rsplit_once(':')
        && port_str.parse::<u16>().ok() == Some(FORBIDDEN_INSECURE_ADB_PORT)
    {
        return Err(StreamError::InsecureAdbForbidden);
    }

    let mut argv = vec![
        "-s".to_owned(),
        serial.to_owned(),
        "shell".to_owned(),
        format!("CLASSPATH={EPHEMERAL_REMOTE_SERVER_PATH}"),
        "app_process".to_owned(),
        "/".to_owned(),
        "com.genymobile.scrcpy.Server".to_owned(),
        "3.1".to_owned(),
        "cleanup=true".to_owned(),
        format!("video_codec={}", spec.codec.as_scrcpy_name()),
        format!("max_fps={}", spec.max_fps),
        format!("video_bit_rate={}", spec.bitrate_kbps.saturating_mul(1000)),
        format!("audio={}", spec.audio_enabled),
        "audio_codec=opus".to_owned(),
    ];

    if let Some(pkg) = spec.package_name {
        let valid_pkg = validate_package_name(pkg)?;
        argv.push(format!(
            "new_display={}x{}/{}",
            spec.width_px, spec.height_px, spec.dpi
        ));
        argv.push(format!("start_app={valid_pkg}"));
    }

    Ok(argv)
}

fn decode_sha256_hex(hex: &str) -> Result<[u8; 32], StreamError> {
    if hex.len() != 64 || !hex.is_ascii() {
        return Err(StreamError::ArtifactChecksumMismatch);
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| StreamError::ArtifactChecksumMismatch)?;
        out[idx] = u8::from_str_radix(s, 16).map_err(|_| StreamError::ArtifactChecksumMismatch)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_pinned_sha256_and_forbids_port_5555() {
        let payload = b"synthetic-scrcpy-server-jar";
        let d = digest::digest(&digest::SHA256, payload);
        let mut hex = String::with_capacity(64);
        for b in d.as_ref() {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }

        assert!(verify_server_artifact_bytes(payload, &hex).is_ok());
        assert_eq!(
            verify_server_artifact_bytes(b"tampered-jar", &hex),
            Err(StreamError::ArtifactChecksumMismatch)
        );

        assert_eq!(
            build_ephemeral_launch_argv(&EphemeralLaunchSpec {
                adb_serial: "192.168.1.42:5555",
                package_name: Some("com.whatsapp"),
                width_px: 540,
                height_px: 1080,
                dpi: 320,
                codec: VideoCodecDto::H265,
                max_fps: 60,
                bitrate_kbps: 8_000,
                audio_enabled: true,
            }),
            Err(StreamError::InsecureAdbForbidden)
        );

        let argv = build_ephemeral_launch_argv(&EphemeralLaunchSpec {
            adb_serial: "192.168.1.42:39481",
            package_name: Some("com.whatsapp"),
            width_px: 540,
            height_px: 1080,
            dpi: 320,
            codec: VideoCodecDto::H265,
            max_fps: 60,
            bitrate_kbps: 8_000,
            audio_enabled: true,
        })
        .expect("valid TLS launch argv");
        assert!(argv.iter().any(|a| a == "new_display=540x1080/320"));
        assert!(argv.iter().any(|a| a == "start_app=com.whatsapp"));
        assert!(argv.iter().any(|a| a == "cleanup=true"));
        assert!(argv.iter().any(|a| a == "audio_codec=opus"));
    }
}
