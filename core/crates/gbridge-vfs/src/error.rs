//! Typed VFS errors with deterministic POSIX `errno` and Windows `NTSTATUS` mappings.

use std::fmt;
use std::io;

use gbridge_proto::v1;

/// Errors returned by [`crate::VfsEngine`] and [`crate::VfsBackend`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VfsError {
    NotFound,
    PermissionDenied,
    AlreadyExists,
    NotADirectory,
    IsADirectory,
    DirectoryNotEmpty,
    InvalidPath(String),
    ReadOnly,
    OutOfRange,
    Io(String),
    TimedOut,
    Disconnected,
    Protocol(String),
    Unsupported,
}

impl fmt::Display for VfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("file or directory not found"),
            Self::PermissionDenied => f.write_str("permission denied"),
            Self::AlreadyExists => f.write_str("entry already exists"),
            Self::NotADirectory => f.write_str("not a directory"),
            Self::IsADirectory => f.write_str("is a directory"),
            Self::DirectoryNotEmpty => f.write_str("directory not empty"),
            Self::InvalidPath(msg) => write!(f, "invalid virtual path: {msg}"),
            Self::ReadOnly => f.write_str("virtual drive is mounted read-only"),
            Self::OutOfRange => f.write_str("offset or length out of range"),
            Self::Io(msg) => write!(f, "virtual filesystem I/O error: {msg}"),
            Self::TimedOut => f.write_str("virtual filesystem RPC timed out"),
            Self::Disconnected => f.write_str("paired device disconnected"),
            Self::Protocol(msg) => write!(f, "VFS protocol error: {msg}"),
            Self::Unsupported => f.write_str("operation not supported"),
        }
    }
}

impl std::error::Error for VfsError {}

impl VfsError {
    /// Convert into wire-level [`v1::VfsErrorCode`].
    #[must_use]
    pub const fn to_proto_code(&self) -> v1::VfsErrorCode {
        match self {
            Self::NotFound => v1::VfsErrorCode::NotFound,
            Self::PermissionDenied => v1::VfsErrorCode::PermissionDenied,
            Self::AlreadyExists => v1::VfsErrorCode::AlreadyExists,
            Self::NotADirectory => v1::VfsErrorCode::NotADirectory,
            Self::IsADirectory => v1::VfsErrorCode::IsADirectory,
            Self::DirectoryNotEmpty => v1::VfsErrorCode::DirectoryNotEmpty,
            Self::InvalidPath(_) => v1::VfsErrorCode::InvalidPath,
            Self::ReadOnly => v1::VfsErrorCode::ReadOnly,
            Self::OutOfRange => v1::VfsErrorCode::OutOfRange,
            Self::Io(_) | Self::Protocol(_) => v1::VfsErrorCode::IoError,
            Self::TimedOut | Self::Disconnected => v1::VfsErrorCode::Disconnected,
            Self::Unsupported => v1::VfsErrorCode::Unsupported,
        }
    }

    /// Construct a [`v1::VfsStatus`] payload representing this error.
    #[must_use]
    pub fn to_proto_status(&self) -> v1::VfsStatus {
        v1::VfsStatus {
            code: self.to_proto_code() as i32,
            message: self.to_string(),
        }
    }

    /// Decode a non-OK [`v1::VfsStatus`] returned over the wire.
    #[must_use]
    pub fn from_proto_status(status: &v1::VfsStatus) -> Option<Self> {
        let code = v1::VfsErrorCode::try_from(status.code).unwrap_or(v1::VfsErrorCode::IoError);
        match code {
            v1::VfsErrorCode::Ok => None,
            v1::VfsErrorCode::NotFound => Some(Self::NotFound),
            v1::VfsErrorCode::PermissionDenied => Some(Self::PermissionDenied),
            v1::VfsErrorCode::AlreadyExists => Some(Self::AlreadyExists),
            v1::VfsErrorCode::NotADirectory => Some(Self::NotADirectory),
            v1::VfsErrorCode::IsADirectory => Some(Self::IsADirectory),
            v1::VfsErrorCode::DirectoryNotEmpty => Some(Self::DirectoryNotEmpty),
            v1::VfsErrorCode::InvalidPath => Some(Self::InvalidPath(status.message.clone())),
            v1::VfsErrorCode::ReadOnly => Some(Self::ReadOnly),
            v1::VfsErrorCode::OutOfRange => Some(Self::OutOfRange),
            v1::VfsErrorCode::IoError => Some(Self::Io(status.message.clone())),
            v1::VfsErrorCode::Disconnected => Some(Self::Disconnected),
            v1::VfsErrorCode::Unsupported => Some(Self::Unsupported),
        }
    }

    /// Map into Linux/POSIX `errno` constants for FUSE3 replies (`FR-VFS-005`).
    #[must_use]
    pub const fn to_posix_errno(&self) -> i32 {
        match self {
            Self::NotFound => 2,                           // ENOENT
            Self::PermissionDenied => 13,                  // EACCES
            Self::AlreadyExists => 17,                     // EEXIST
            Self::NotADirectory => 20,                     // ENOTDIR
            Self::IsADirectory => 21,                      // EISDIR
            Self::InvalidPath(_) | Self::OutOfRange => 22, // EINVAL
            Self::ReadOnly => 30,                          // EROFS
            Self::DirectoryNotEmpty => 39,                 // ENOTEMPTY
            Self::Unsupported => 95,                       // EOPNOTSUPP
            Self::Disconnected => 107,                     // ENOTCONN
            Self::TimedOut => 110,                         // ETIMEDOUT
            Self::Io(_) | Self::Protocol(_) => 5,          // EIO
        }
    }

    /// Map into Windows `NTSTATUS` values for `WinFsp` callbacks (`FR-VFS-005`).
    #[must_use]
    pub const fn to_ntstatus(&self) -> u32 {
        match self {
            Self::NotFound => 0xC000_0034,          // STATUS_OBJECT_NAME_NOT_FOUND
            Self::PermissionDenied => 0xC000_0022,  // STATUS_ACCESS_DENIED
            Self::AlreadyExists => 0xC000_0035,     // STATUS_OBJECT_NAME_COLLISION
            Self::NotADirectory => 0xC000_0103,     // STATUS_NOT_A_DIRECTORY
            Self::IsADirectory => 0xC000_00BA,      // STATUS_FILE_IS_A_DIRECTORY
            Self::DirectoryNotEmpty => 0xC000_0101, // STATUS_DIRECTORY_NOT_EMPTY
            Self::InvalidPath(_) => 0xC000_0033,    // STATUS_OBJECT_NAME_INVALID
            Self::ReadOnly => 0xC000_00A2,          // STATUS_MEDIA_WRITE_PROTECTED
            Self::OutOfRange => 0xC000_0011,        // STATUS_END_OF_FILE
            Self::TimedOut | Self::Disconnected => 0xC000_009D, // STATUS_DEVICE_NOT_CONNECTED
            Self::Unsupported => 0xC000_00BB,       // STATUS_NOT_SUPPORTED
            Self::Io(_) | Self::Protocol(_) => 0xC000_00E9, // STATUS_UNEXPECTED_IO_ERROR
        }
    }
}

impl From<io::Error> for VfsError {
    fn from(err: io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::NotFound => Self::NotFound,
            io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            io::ErrorKind::AlreadyExists => Self::AlreadyExists,
            io::ErrorKind::NotADirectory => Self::NotADirectory,
            io::ErrorKind::IsADirectory => Self::IsADirectory,
            io::ErrorKind::DirectoryNotEmpty => Self::DirectoryNotEmpty,
            io::ErrorKind::InvalidInput => Self::InvalidPath(err.to_string()),
            io::ErrorKind::ReadOnlyFilesystem => Self::ReadOnly,
            io::ErrorKind::TimedOut => Self::TimedOut,
            io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::NotConnected => Self::Disconnected,
            io::ErrorKind::Unsupported => Self::Unsupported,
            _ => Self::Io(err.to_string()),
        }
    }
}
