//! Compact binary RPC framing for the Spike S1 virtual filesystem over QUIC streams.

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum allowed RPC frame size (4 MiB) to bound memory allocation on malformed frames.
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum read length permitted in a single `ReadRange` RPC (2 MiB).
pub const MAX_READ_LEN: u32 = 2 * 1024 * 1024;

/// POSIX-style file kind mirrored across the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EntryKind {
    Directory = 1,
    RegularFile = 2,
}

impl EntryKind {
    fn from_u8(val: u8) -> io::Result<Self> {
        match val {
            1 => Ok(Self::Directory),
            2 => Ok(Self::RegularFile),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown EntryKind discriminant: {other}"),
            )),
        }
    }
}

/// Wire metadata for a file or directory node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMeta {
    pub ino: u64,
    pub size: u64,
    pub kind: EntryKind,
    pub perm: u16,
    pub nlink: u32,
    pub mtime_secs: u64,
}

/// Directory entry including full metadata so a single `ReadDir` RPC hydrates caches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryMeta {
    pub name: String,
    pub meta: FileMeta,
}

/// Client-to-server VFS RPC request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    GetAttr { ino: u64 },
    Lookup { parent: u64, name: String },
    ReadDir { ino: u64 },
    ReadRange { ino: u64, offset: u64, len: u32 },
}

/// Server-to-client VFS RPC response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    Attr(FileMeta),
    DirEntries(Vec<DirEntryMeta>),
    Data(Vec<u8>),
    Error { errno: i32 },
}

const REQ_GET_ATTR: u8 = 1;
const REQ_LOOKUP: u8 = 2;
const REQ_READ_DIR: u8 = 3;
const REQ_READ_RANGE: u8 = 4;

const RESP_ATTR: u8 = 1;
const RESP_DIR_ENTRIES: u8 = 2;
const RESP_DATA: u8 = 3;
const RESP_ERROR: u8 = 4;

impl Request {
    /// Encode a request into a freshly allocated byte vector.
    ///
    /// # Errors
    /// Returns an error if string lengths exceed wire limits.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(32);
        match self {
            Self::GetAttr { ino } => {
                buf.push(REQ_GET_ATTR);
                buf.extend_from_slice(&ino.to_be_bytes());
            }
            Self::Lookup { parent, name } => {
                let name_bytes = name.as_bytes();
                let name_len = u16::try_from(name_bytes.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "lookup name exceeds u16::MAX")
                })?;
                buf.push(REQ_LOOKUP);
                buf.extend_from_slice(&parent.to_be_bytes());
                buf.extend_from_slice(&name_len.to_be_bytes());
                buf.extend_from_slice(name_bytes);
            }
            Self::ReadDir { ino } => {
                buf.push(REQ_READ_DIR);
                buf.extend_from_slice(&ino.to_be_bytes());
            }
            Self::ReadRange { ino, offset, len } => {
                buf.push(REQ_READ_RANGE);
                buf.extend_from_slice(&ino.to_be_bytes());
                buf.extend_from_slice(&offset.to_be_bytes());
                buf.extend_from_slice(&len.to_be_bytes());
            }
        }
        Ok(buf)
    }

    /// Decode a request from a framed payload slice.
    ///
    /// # Errors
    /// Returns an error if the payload is truncated or malformed.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut cursor = Cursor::new(bytes);
        let tag = cursor.read_u8()?;
        let req = match tag {
            REQ_GET_ATTR => Self::GetAttr {
                ino: cursor.read_u64()?,
            },
            REQ_LOOKUP => {
                let parent = cursor.read_u64()?;
                let name_len = usize::from(cursor.read_u16()?);
                let name = String::from_utf8(cursor.read_bytes(name_len)?.to_vec())
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                Self::Lookup { parent, name }
            }
            REQ_READ_DIR => Self::ReadDir {
                ino: cursor.read_u64()?,
            },
            REQ_READ_RANGE => Self::ReadRange {
                ino: cursor.read_u64()?,
                offset: cursor.read_u64()?,
                len: cursor.read_u32()?,
            },
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown request tag: {other}"),
                ));
            }
        };
        cursor.ensure_exhausted()?;
        Ok(req)
    }
}

impl Response {
    /// Encode a response into a byte vector.
    ///
    /// # Errors
    /// Returns an error if collection lengths exceed wire limits.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        match self {
            Self::Attr(meta) => {
                let mut buf = Vec::with_capacity(32);
                buf.push(RESP_ATTR);
                write_meta(&mut buf, *meta);
                Ok(buf)
            }
            Self::DirEntries(entries) => {
                let count = u32::try_from(entries.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "too many directory entries")
                })?;
                let mut buf = Vec::with_capacity(5 + entries.len() * 64);
                buf.push(RESP_DIR_ENTRIES);
                buf.extend_from_slice(&count.to_be_bytes());
                for entry in entries {
                    let name_bytes = entry.name.as_bytes();
                    let name_len = u16::try_from(name_bytes.len()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "entry name exceeds u16::MAX")
                    })?;
                    buf.extend_from_slice(&name_len.to_be_bytes());
                    buf.extend_from_slice(name_bytes);
                    write_meta(&mut buf, entry.meta);
                }
                Ok(buf)
            }
            Self::Data(data) => {
                let data_len = u32::try_from(data.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "data payload exceeds u32::MAX")
                })?;
                let mut buf = Vec::with_capacity(5 + data.len());
                buf.push(RESP_DATA);
                buf.extend_from_slice(&data_len.to_be_bytes());
                buf.extend_from_slice(data);
                Ok(buf)
            }
            Self::Error { errno } => {
                let mut buf = Vec::with_capacity(5);
                buf.push(RESP_ERROR);
                buf.extend_from_slice(&errno.to_be_bytes());
                Ok(buf)
            }
        }
    }

    /// Decode a response from a framed payload slice.
    ///
    /// # Errors
    /// Returns an error if the payload is truncated or malformed.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut cursor = Cursor::new(bytes);
        let tag = cursor.read_u8()?;
        let resp = match tag {
            RESP_ATTR => Self::Attr(read_meta(&mut cursor)?),
            RESP_DIR_ENTRIES => {
                let count = cursor.read_u32()? as usize;
                let mut entries = Vec::with_capacity(count.min(4096));
                for _ in 0..count {
                    let name_len = usize::from(cursor.read_u16()?);
                    let name = String::from_utf8(cursor.read_bytes(name_len)?.to_vec())
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                    let meta = read_meta(&mut cursor)?;
                    entries.push(DirEntryMeta { name, meta });
                }
                Self::DirEntries(entries)
            }
            RESP_DATA => {
                let data_len = cursor.read_u32()? as usize;
                let data = cursor.read_bytes(data_len)?.to_vec();
                Self::Data(data)
            }
            RESP_ERROR => Self::Error {
                errno: cursor.read_i32()?,
            },
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown response tag: {other}"),
                ));
            }
        };
        cursor.ensure_exhausted()?;
        Ok(resp)
    }
}

fn write_meta(buf: &mut Vec<u8>, meta: FileMeta) {
    buf.extend_from_slice(&meta.ino.to_be_bytes());
    buf.extend_from_slice(&meta.size.to_be_bytes());
    buf.push(meta.kind as u8);
    buf.extend_from_slice(&meta.perm.to_be_bytes());
    buf.extend_from_slice(&meta.nlink.to_be_bytes());
    buf.extend_from_slice(&meta.mtime_secs.to_be_bytes());
}

fn read_meta(cursor: &mut Cursor<'_>) -> io::Result<FileMeta> {
    let ino = cursor.read_u64()?;
    let size = cursor.read_u64()?;
    let kind = EntryKind::from_u8(cursor.read_u8()?)?;
    let perm = cursor.read_u16()?;
    let nlink = cursor.read_u32()?;
    let mtime_secs = cursor.read_u64()?;
    Ok(FileMeta {
        ino,
        size,
        kind,
        perm,
        nlink,
        mtime_secs,
    })
}

/// Write a 4-byte big-endian length-prefixed frame to an async writer.
///
/// # Errors
/// Returns an error if the payload exceeds [`MAX_FRAME_BYTES`] or writing fails.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("frame too large: {} > {MAX_FRAME_BYTES}", payload.len()),
        ));
    }
    let len = u32::try_from(payload.len()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "frame length exceeds u32::MAX")
    })?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    Ok(())
}

/// Read a 4-byte big-endian length-prefixed frame from an async reader.
///
/// # Errors
/// Returns an error if the frame exceeds [`MAX_FRAME_BYTES`] or reading fails.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("incoming frame too large: {len} > {MAX_FRAME_BYTES}"),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

struct Cursor<'a> {
    slice: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(slice: &'a [u8]) -> Self {
        Self { slice, pos: 0 }
    }

    fn read_bytes(&mut self, len: usize) -> io::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "frame cursor overflow"))?;
        if end > self.slice.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated frame",
            ));
        }
        let out = &self.slice[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn read_u8(&mut self) -> io::Result<u8> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> io::Result<u16> {
        let mut arr = [0u8; 2];
        arr.copy_from_slice(self.read_bytes(2)?);
        Ok(u16::from_be_bytes(arr))
    }

    fn read_u32(&mut self) -> io::Result<u32> {
        let mut arr = [0u8; 4];
        arr.copy_from_slice(self.read_bytes(4)?);
        Ok(u32::from_be_bytes(arr))
    }

    fn read_i32(&mut self) -> io::Result<i32> {
        let mut arr = [0u8; 4];
        arr.copy_from_slice(self.read_bytes(4)?);
        Ok(i32::from_be_bytes(arr))
    }

    fn read_u64(&mut self) -> io::Result<u64> {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(self.read_bytes(8)?);
        Ok(u64::from_be_bytes(arr))
    }

    fn ensure_exhausted(&self) -> io::Result<()> {
        if self.pos != self.slice.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing bytes in frame",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_requests_and_responses() {
        let reqs = vec![
            Request::GetAttr { ino: 42 },
            Request::Lookup {
                parent: 3,
                name: "PXL_0001.jpg".to_owned(),
            },
            Request::ReadDir { ino: 3 },
            Request::ReadRange {
                ino: 5,
                offset: 1024,
                len: 65536,
            },
        ];
        for req in reqs {
            let encoded = req.encode().expect("encode request");
            let decoded = Request::decode(&encoded).expect("decode request");
            assert_eq!(req, decoded);
        }

        let meta = FileMeta {
            ino: 5,
            size: 200 * 1024 * 1024,
            kind: EntryKind::RegularFile,
            perm: 0o644,
            nlink: 1,
            mtime_secs: 1_764_170_000,
        };
        let resps = vec![
            Response::Attr(meta),
            Response::DirEntries(vec![DirEntryMeta {
                name: "sample.mp4".to_owned(),
                meta,
            }]),
            Response::Data(vec![1, 2, 3, 4]),
            Response::Error { errno: 2 },
        ];
        for resp in resps {
            let encoded = resp.encode().expect("encode response");
            let decoded = Response::decode(&encoded).expect("decode response");
            assert_eq!(resp, decoded);
        }
    }
}
