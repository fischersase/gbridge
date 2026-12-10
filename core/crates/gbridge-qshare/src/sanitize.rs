//! Strict filename sanitization and Windows Mark-of-the-Web (`Zone.Identifier`) tagging
//! (`ADR-0006`).

use crate::error::QShareError;

const WINDOWS_RESERVED_STEMS: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Sanitize an untrusted incoming Quick Share filename to a safe basename (`ADR-0006`).
///
/// Rejects path separators, `..` traversal, null/control characters, empty names, trailing dots
/// or spaces (Windows NTFS quirk), and reserved Windows device names (`CON`, `NUL`, `COM1`, ...).
///
/// # Errors
/// Returns [`QShareError::UnsafeFilename`] if the filename violates any security rule.
pub fn sanitize_incoming_filename(raw: &str) -> Result<String, QShareError> {
    if raw.is_empty()
        || raw.len() > 255
        || raw.contains('\0')
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains(':')
        || raw.chars().any(char::is_control)
    {
        return Err(QShareError::UnsafeFilename(raw.to_owned()));
    }

    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.ends_with('.')
        || trimmed.ends_with(' ')
    {
        return Err(QShareError::UnsafeFilename(raw.to_owned()));
    }

    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    if WINDOWS_RESERVED_STEMS
        .iter()
        .any(|reserved| stem.eq_ignore_ascii_case(reserved))
    {
        return Err(QShareError::UnsafeFilename(raw.to_owned()));
    }

    Ok(trimmed.to_owned())
}

/// Generate Windows NTFS Alternate Data Stream (`<file>:Zone.Identifier`) content marking files
/// received from non-paired Quick Share senders as untrusted Internet Zone (`ZoneId=3`, `ADR-0006`).
#[must_use]
pub fn windows_mark_of_the_web_payload(sender_label: &str) -> String {
    let safe_sender: String = sender_label
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    format!("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=about:gbridge-qshare:{safe_sender}\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_valid_names_and_rejects_traversal_and_windows_reserved_names() {
        assert_eq!(
            sanitize_incoming_filename("PXL_20261201.jpg").expect("valid"),
            "PXL_20261201.jpg"
        );
        assert_eq!(
            sanitize_incoming_filename("Urlaub München.pdf").expect("valid utf8"),
            "Urlaub München.pdf"
        );

        for bad in [
            "",
            ".",
            "..",
            "../evil.exe",
            "sub/file.txt",
            "sub\\file.txt",
            "C:autoexec.bat",
            "bad\0name.txt",
            "CON",
            "nul.txt",
            "COM1.png",
            "lpt9.pdf",
            "trailing.",
        ] {
            assert!(
                sanitize_incoming_filename(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        let motw = windows_mark_of_the_web_payload("Guest Pixel");
        assert!(motw.contains("ZoneId=3"));
    }
}
