#[cfg(target_arch = "x86_64")]
mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use x86_64::*;

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64::*;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("linux_injector only supports x86_64 and aarch64 Linux");

use crate::elf::RemoteLibc;
use crate::error::Result;

pub const RTLD_NOW: u64 = 2;

pub enum Payload<'a> {
    DlopenPath(&'a str),
    MemfdDlopen(&'a [u8]),
    RawShellcode(&'a [u8]),
}

pub fn round_up_page(len: usize) -> Result<u32> {
    let page = rustix::param::page_size();
    let aligned = len
        .checked_add(page - 1)
        .map(|n| (n / page) * page)
        .ok_or(crate::error::Error::PayloadTooLarge(len))?;
    u32::try_from(aligned).map_err(|_| crate::error::Error::PayloadTooLarge(len))
}

pub fn build_stage2(payload: &Payload<'_>, libc: &RemoteLibc) -> Result<Vec<u8>> {
    match payload {
        Payload::DlopenPath(path) => build_dlopen_path(path, libc),
        Payload::MemfdDlopen(data) => build_memfd_dlopen(data, libc),
        Payload::RawShellcode(code) => Ok(build_raw_shellcode(code, libc)),
    }
}
