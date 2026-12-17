use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("failed to open {path}: {source}")]
    Open {
        path: PathBuf,
        #[source]
        source: rustix::io::Errno,
    },

    #[error("failed to read remote memory at {addr:#x}: {source}")]
    RemoteRead {
        addr: u64,
        #[source]
        source: rustix::io::Errno,
    },

    #[error("short read at {addr:#x}: expected {expected} bytes, got {actual}")]
    ShortRead {
        addr: u64,
        expected: usize,
        actual: usize,
    },

    #[error("failed to write remote memory at {addr:#x}: {source}")]
    RemoteWrite {
        addr: u64,
        #[source]
        source: rustix::io::Errno,
    },

    #[error("short write at {addr:#x}: expected {expected} bytes, got {actual}")]
    ShortWrite {
        addr: u64,
        expected: usize,
        actual: usize,
    },

    #[error("failed to read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("cannot find suitable remote libc with symbols ({symbol}, {mailbox}, dlopen, sprintf)")]
    LibcNotFound { symbol: String, mailbox: String },

    #[error("mailbox at {addr:#x} is not writable (read back {read_back:#x} after writing 0)")]
    MailboxNotWritable { addr: u64, read_back: u64 },

    #[error("remote mmap failed with errno {0}")]
    RemoteMmapFailed(i64),

    #[error("stage 1 allocation length {0} overflows u32")]
    PayloadTooLarge(usize),

    #[cfg(target_arch = "x86_64")]
    #[error("stage 1 PC-relative displacement {delta:#x} is out of range for target {target:#x} -> mailbox {mailbox:#x}")]
    DisplacementOutOfRange {
        target: u64,
        mailbox: u64,
        delta: i64,
    },

    #[error("payload path contains interior NUL byte")]
    InteriorNul,

    #[error("timed out waiting for target process to invoke `{symbol}`")]
    Timeout { symbol: String },
}

pub type Result<T> = std::result::Result<T, Error>;
