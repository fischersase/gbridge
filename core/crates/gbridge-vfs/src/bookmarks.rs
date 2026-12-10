//! Desktop file manager sidebar bookmark helpers (GTK/Nautilus & KDE/Dolphin, `FR-VFS-001`).

use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Compute the default Linux user mountpoint (`$HOME/<device_label>`, e.g. `~/Google Pixel`).
#[must_use]
pub fn default_linux_mountpoint(device_label: &str) -> PathBuf {
    let safe_label = sanitize_mount_label(device_label);
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
    home.join(safe_label)
}

/// Sanitize a paired device name into a safe single directory component.
#[must_use]
pub fn sanitize_mount_label(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, '/' | '\\' | '\0') && !c.is_control())
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        "Google Pixel".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Convert an absolute filesystem path into a percent-encoded `file://` URI.
#[must_use]
pub fn path_to_file_uri(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut uri = String::from("file://");
    for byte in raw.as_bytes() {
        let ch = *byte as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '/' | '-' | '_' | '.' | '~') {
            uri.push(ch);
        } else {
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri
}

/// Idempotently add or update a GTK/Nautilus sidebar bookmark in `bookmarks_file`.
///
/// # Errors
/// Returns an `io::Error` if creating parent directories or writing the file fails.
pub fn register_gtk_bookmark(
    bookmarks_file: &Path,
    mountpoint: &Path,
    label: &str,
) -> io::Result<()> {
    if let Some(parent) = bookmarks_file.parent() {
        fs::create_dir_all(parent)?;
    }
    let uri = path_to_file_uri(mountpoint);
    let safe_label = sanitize_mount_label(label);
    let desired = format!("{uri} {safe_label}");

    let existing = fs::read_to_string(bookmarks_file).unwrap_or_default();
    let mut lines: Vec<String> = existing
        .lines()
        .filter(|line| {
            let first_token = line.split_whitespace().next().unwrap_or("");
            first_token != uri
        })
        .map(ToOwned::to_owned)
        .collect();
    lines.push(desired);

    let mut content = lines.join("\n");
    content.push('\n');
    fs::write(bookmarks_file, content)
}

/// Remove any GTK/Nautilus sidebar bookmark pointing to `mountpoint`.
///
/// # Errors
/// Returns an `io::Error` if updating the existing bookmarks file fails.
pub fn unregister_gtk_bookmark(bookmarks_file: &Path, mountpoint: &Path) -> io::Result<()> {
    let Ok(existing) = fs::read_to_string(bookmarks_file) else {
        return Ok(());
    };
    let uri = path_to_file_uri(mountpoint);
    let lines: Vec<&str> = existing
        .lines()
        .filter(|line| line.split_whitespace().next().unwrap_or("") != uri)
        .collect();
    let mut content = lines.join("\n");
    if !content.is_empty() {
        content.push('\n');
    }
    fs::write(bookmarks_file, content)
}

/// Default path to the current user's GTK-3.0/Nautilus bookmarks file.
#[must_use]
pub fn default_gtk_bookmarks_path() -> Option<PathBuf> {
    if let Some(cfg) = std::env::var_os("XDG_CONFIG_HOME")
        && !cfg.is_empty()
    {
        return Some(PathBuf::from(cfg).join("gtk-3.0").join("bookmarks"));
    }
    std::env::var_os("HOME").map(|h| {
        PathBuf::from(h)
            .join(".config")
            .join("gtk-3.0")
            .join("bookmarks")
    })
}

/// Idempotently add a KDE/Dolphin `user-places.xbel` entry for `mountpoint`.
///
/// # Errors
/// Returns an `io::Error` if reading or writing `places_file` fails.
pub fn register_kde_place(places_file: &Path, mountpoint: &Path, label: &str) -> io::Result<()> {
    if let Some(parent) = places_file.parent() {
        fs::create_dir_all(parent)?;
    }
    let uri = path_to_file_uri(mountpoint);
    let safe_label = escape_xml(&sanitize_mount_label(label));
    let entry = format!(
        " <bookmark href=\"{uri}\">\n  <title>{safe_label}</title>\n  <info>\n   <metadata owner=\"http://freedesktop.org\">\n    <bookmark:icon name=\"phone\"/>\n   </metadata>\n  </info>\n </bookmark>\n"
    );

    let existing = fs::read_to_string(places_file).unwrap_or_else(|_| {
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE xbel>\n<xbel>\n</xbel>\n".to_owned()
    });
    if existing.contains(&format!("href=\"{uri}\"")) {
        return Ok(());
    }
    let updated = existing.rfind("</xbel>").map_or_else(
        || format!("{existing}{entry}"),
        |idx| {
            let mut out = String::with_capacity(existing.len() + entry.len());
            out.push_str(&existing[..idx]);
            out.push_str(&entry);
            out.push_str(&existing[idx..]);
            out
        },
    );
    fs::write(places_file, updated)
}

fn escape_xml(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gtk_and_kde_bookmarks_register_idempotently_and_unregister() {
        let dir = tempfile::tempdir().expect("tempdir");
        let gtk_file = dir.path().join("gtk-3.0/bookmarks");
        let kde_file = dir.path().join("user-places.xbel");
        let mountpoint = Path::new("/home/user/Google Pixel");

        register_gtk_bookmark(&gtk_file, mountpoint, "Pixel 10 Pro").expect("reg gtk");
        register_gtk_bookmark(&gtk_file, mountpoint, "Pixel 10 Pro").expect("reg gtk twice");
        let gtk_text = fs::read_to_string(&gtk_file).expect("read gtk");
        assert_eq!(gtk_text.lines().count(), 1);
        assert!(gtk_text.contains("file:///home/user/Google%20Pixel Pixel 10 Pro"));

        unregister_gtk_bookmark(&gtk_file, mountpoint).expect("unreg gtk");
        assert_eq!(fs::read_to_string(&gtk_file).expect("read empty"), "");

        register_kde_place(&kde_file, mountpoint, "Pixel <10> & Pro").expect("reg kde");
        register_kde_place(&kde_file, mountpoint, "Pixel <10> & Pro").expect("reg kde twice");
        let kde_text = fs::read_to_string(&kde_file).expect("read kde");
        assert_eq!(
            kde_text.matches("file:///home/user/Google%20Pixel").count(),
            1
        );
        assert!(kde_text.contains("Pixel &lt;10&gt; &amp; Pro"));
    }
}
