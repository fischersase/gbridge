//! Curated Virtual Drive root layout mapping (`FR-VFS-003`).
//!
//! Supports two modes:
//! - [`LayoutMode::Curated`] (default): exposes top-level shortcuts (`Internal Storage`,
//!   `Photos & Camera`, `Screenshots`, `Downloads`, `Documents`) resolving transparently
//!   to underlying phone paths with zero duplicate storage.
//! - [`LayoutMode::DirectRoot`]: maps virtual root directly to `/storage/emulated/0`.

use gbridge_proto::v1;

use crate::error::VfsError;

/// Drive root presentation mode (`core-specification.md` Section 4.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LayoutMode {
    #[default]
    Curated,
    DirectRoot,
}

/// Curated top-level virtual directory entry definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CuratedFolder {
    pub display_name: &'static str,
    pub remote_prefix: &'static str,
}

/// Built-in curated root shortcuts matching `core-specification.md` Section 4.1.
pub const CURATED_FOLDERS: &[CuratedFolder] = &[
    CuratedFolder {
        display_name: "Internal Storage",
        remote_prefix: "",
    },
    CuratedFolder {
        display_name: "Photos & Camera",
        remote_prefix: "DCIM/Camera",
    },
    CuratedFolder {
        display_name: "Screenshots",
        remote_prefix: "Pictures/Screenshots",
    },
    CuratedFolder {
        display_name: "Downloads",
        remote_prefix: "Download",
    },
    CuratedFolder {
        display_name: "Documents",
        remote_prefix: "Documents",
    },
];

/// Resolution result for a virtual desktop path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedVirtualPath {
    /// Synthetic virtual root directory (only in [`LayoutMode::Curated`]).
    VirtualRoot,
    /// Path mapped to a canonical relative remote phone path (empty string = phone root).
    Remote {
        remote_path: String,
        /// `true` if this path is one of the immutable curated root folders themselves.
        is_curated_anchor: bool,
    },
}

/// Maps desktop virtual paths (e.g. `Photos & Camera/IMG_001.jpg`) to canonical phone paths.
#[derive(Debug, Clone, Copy, Default)]
pub struct DriveLayout {
    mode: LayoutMode,
}

impl DriveLayout {
    #[must_use]
    pub const fn new(mode: LayoutMode) -> Self {
        Self { mode }
    }

    #[must_use]
    pub const fn mode(self) -> LayoutMode {
        self.mode
    }

    /// Normalize a virtual path into clean slash-separated relative segments.
    ///
    /// Rejects `..`, null bytes, and ASCII control characters immediately.
    ///
    /// # Errors
    /// Returns [`VfsError::InvalidPath`] on traversal or control characters.
    pub fn normalize_virtual_path(raw: &str) -> Result<String, VfsError> {
        if raw.contains('\0') || raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(VfsError::InvalidPath(
                "control characters or NUL bytes are forbidden".to_owned(),
            ));
        }

        let unified = raw.replace('\\', "/");
        let mut segments = Vec::new();
        for seg in unified.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(VfsError::InvalidPath(
                    "parent directory traversal ('..') is forbidden".to_owned(),
                ));
            }
            segments.push(seg);
        }
        Ok(segments.join("/"))
    }

    /// Resolve a desktop virtual path into either the synthetic root or a remote phone path.
    ///
    /// # Errors
    /// Returns [`VfsError::InvalidPath`] or [`VfsError::NotFound`] for unknown curated root names.
    pub fn resolve(self, virtual_path: &str) -> Result<ResolvedVirtualPath, VfsError> {
        let normalized = Self::normalize_virtual_path(virtual_path)?;
        match self.mode {
            LayoutMode::DirectRoot => Ok(ResolvedVirtualPath::Remote {
                remote_path: normalized,
                is_curated_anchor: false,
            }),
            LayoutMode::Curated => {
                if normalized.is_empty() {
                    return Ok(ResolvedVirtualPath::VirtualRoot);
                }
                let (top, rest) = match normalized.split_once('/') {
                    Some((head, tail)) => (head, Some(tail)),
                    None => (normalized.as_str(), None),
                };

                let Some(folder) = CURATED_FOLDERS.iter().find(|f| f.display_name == top) else {
                    return Err(VfsError::NotFound);
                };

                let remote_path = match (folder.remote_prefix.is_empty(), rest) {
                    (true, None) => String::new(),
                    (true, Some(tail)) => tail.to_owned(),
                    (false, None) => folder.remote_prefix.to_owned(),
                    (false, Some(tail)) => format!("{}/{tail}", folder.remote_prefix),
                };
                Ok(ResolvedVirtualPath::Remote {
                    remote_path,
                    is_curated_anchor: rest.is_none(),
                })
            }
        }
    }

    /// Build synthetic [`v1::FileEntry`] entries for the curated drive root (`/`).
    #[must_use]
    pub fn curated_root_entries(now_unix_ns: i64) -> Vec<v1::FileEntry> {
        CURATED_FOLDERS
            .iter()
            .map(|folder| v1::FileEntry {
                name: folder.display_name.to_owned(),
                path: folder.display_name.to_owned(),
                kind: v1::FileKind::Directory as i32,
                size: 0,
                modified_unix_ns: now_unix_ns,
                created_unix_ns: now_unix_ns,
                mode: 0o555,
                read_only: true,
                mime_type: String::new(),
            })
            .collect()
    }

    /// Synthetic directory metadata for the drive root (`/`).
    #[must_use]
    pub fn root_entry(now_unix_ns: i64) -> v1::FileEntry {
        v1::FileEntry {
            name: String::new(),
            path: String::new(),
            kind: v1::FileKind::Directory as i32,
            size: 0,
            modified_unix_ns: now_unix_ns,
            created_unix_ns: now_unix_ns,
            mode: 0o555,
            read_only: true,
            mime_type: String::new(),
        }
    }

    /// Return all virtual paths (and their parent dirs) affected when `remote_path` mutates.
    #[must_use]
    pub fn virtual_paths_for_remote(self, remote_path: &str) -> Vec<String> {
        let clean = remote_path.trim_matches('/');
        match self.mode {
            LayoutMode::DirectRoot => vec![clean.to_owned()],
            LayoutMode::Curated => {
                let mut out = Vec::new();
                for folder in CURATED_FOLDERS {
                    if folder.remote_prefix.is_empty() {
                        if clean.is_empty() {
                            out.push(folder.display_name.to_owned());
                        } else {
                            out.push(format!("{}/{clean}", folder.display_name));
                        }
                    } else if clean == folder.remote_prefix {
                        out.push(folder.display_name.to_owned());
                    } else if let Some(rest) =
                        clean.strip_prefix(&format!("{}/", folder.remote_prefix))
                    {
                        out.push(format!("{}/{rest}", folder.display_name));
                    }
                }
                out
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curated_layout_maps_shortcuts_and_watch_paths() {
        let layout = DriveLayout::new(LayoutMode::Curated);
        assert_eq!(
            layout.resolve("/").expect("root"),
            ResolvedVirtualPath::VirtualRoot
        );
        assert_eq!(
            layout
                .resolve("/Photos & Camera/IMG_001.jpg")
                .expect("photo"),
            ResolvedVirtualPath::Remote {
                remote_path: "DCIM/Camera/IMG_001.jpg".to_owned(),
                is_curated_anchor: false,
            }
        );
        assert_eq!(
            layout
                .resolve("Internal Storage/DCIM/Camera")
                .expect("internal"),
            ResolvedVirtualPath::Remote {
                remote_path: "DCIM/Camera".to_owned(),
                is_curated_anchor: false,
            }
        );
        assert_eq!(
            layout.resolve("Downloads").expect("downloads"),
            ResolvedVirtualPath::Remote {
                remote_path: "Download".to_owned(),
                is_curated_anchor: true,
            }
        );
        assert_eq!(layout.resolve("UnknownFolder"), Err(VfsError::NotFound));

        let affected = layout.virtual_paths_for_remote("DCIM/Camera/IMG_001.jpg");
        assert!(affected.contains(&"Internal Storage/DCIM/Camera/IMG_001.jpg".to_owned()));
        assert!(affected.contains(&"Photos & Camera/IMG_001.jpg".to_owned()));
    }

    #[test]
    fn normalizer_rejects_traversal_and_control_chars() {
        assert!(matches!(
            DriveLayout::normalize_virtual_path("../etc/passwd"),
            Err(VfsError::InvalidPath(_))
        ));
        assert!(matches!(
            DriveLayout::normalize_virtual_path("DCIM/\0evil"),
            Err(VfsError::InvalidPath(_))
        ));
        assert!(matches!(
            DriveLayout::normalize_virtual_path("DCIM/foo\nbar"),
            Err(VfsError::InvalidPath(_))
        ));
    }
}
