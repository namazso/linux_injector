use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use rustix::fd::OwnedFd;
use rustix::fs::{Mode, OFlags, open};
use rustix::io::{pread, pwrite};
use zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::arch;
use crate::error::{Error, Result};

// Guarded access to a target process's virtual address space via `/proc/<pid>/mem`.
pub struct RemoteMem {
    fd: OwnedFd,
}

impl RemoteMem {
    pub fn open(pid: u32) -> Result<Self> {
        let path = PathBuf::from(format!("/proc/{pid}/mem"));
        let fd = open(&path, OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
            .map_err(|source| Error::Open { path, source })?;
        Ok(Self { fd })
    }

    pub fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        let mut offset = 0;
        while offset < buf.len() {
            let cur = addr.wrapping_add(offset as u64);
            let n = pread(&self.fd, &mut buf[offset..], cur)
                .map_err(|source| Error::RemoteRead { addr: cur, source })?;
            if n == 0 {
                return Err(Error::ShortRead {
                    addr,
                    expected: buf.len(),
                    actual: offset,
                });
            }
            offset += n;
        }
        Ok(())
    }

    pub fn write_bytes(&self, addr: u64, buf: &[u8]) -> Result<()> {
        let mut offset = 0;
        while offset < buf.len() {
            let cur = addr.wrapping_add(offset as u64);
            let n = pwrite(&self.fd, &buf[offset..], cur)
                .map_err(|source| Error::RemoteWrite { addr: cur, source })?;
            if n == 0 {
                return Err(Error::ShortWrite {
                    addr,
                    expected: buf.len(),
                    actual: offset,
                });
            }
            offset += n;
        }
        Ok(())
    }

    pub fn read_val<T: FromBytes + IntoBytes>(&self, addr: u64) -> Result<T> {
        let mut val = T::new_zeroed();
        self.read_bytes(addr, val.as_mut_bytes())?;
        Ok(val)
    }

    pub fn write_val<T: IntoBytes + Immutable>(&self, addr: u64, val: &T) -> Result<()> {
        self.write_bytes(addr, val.as_bytes())
    }

    // Parks threads at `addr` with a self-branch, waits `settle` for in-flight
    // calls to drain out of the patched region, writes the tail, then unparks
    // by overwriting the entry instruction last.
    pub fn write_code(&self, addr: u64, code: &[u8], settle: Duration) -> Result<()> {
        let park = arch::PARK_INSN;
        if code.len() <= park.len() {
            return self.write_bytes(addr, code);
        }
        self.write_bytes(addr, park)?;
        thread::sleep(settle);
        self.write_bytes(addr + park.len() as u64, &code[park.len()..])?;
        self.write_bytes(addr, &code[..park.len()])
    }
}
