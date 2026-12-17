use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

use zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::error::{Error, Result};
use crate::mem::RemoteMem;

const ELFMAG: [u8; 4] = *b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;

const DT_NULL: i64 = 0;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_SYMENT: i64 = 11;
const DT_GNU_HASH: i64 = 0x6fff_fef5;

#[cfg(target_arch = "x86_64")]
const EXPECTED_MACHINE: u16 = 62; // EM_X86_64
#[cfg(target_arch = "aarch64")]
const EXPECTED_MACHINE: u16 = 183; // EM_AARCH64

#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable)]
struct Elf64Ehdr {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable)]
struct Elf64Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable)]
struct Elf64Dyn {
    d_tag: i64,
    d_val: u64,
}

#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable)]
struct Elf64Sym {
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
}

#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable)]
struct GnuHashHeader {
    nbuckets: u32,
    symoffset: u32,
    bloom_size: u32,
    bloom_shift: u32,
}

pub struct RemoteLibc {
    pub base: u64,
    pub path: Option<String>,
    pub mailbox: u64,
    pub hijack_fn: u64,
    pub dlopen: u64,
    pub sprintf: u64,
}

struct RemoteElf<'a> {
    mem: &'a RemoteMem,
    load_bias: u64,
    symtab: u64,
    strtab: u64,
    syment: u64,
    hash: Option<u64>,
    gnu_hash: Option<u64>,
}

impl<'a> RemoteElf<'a> {
    fn parse(mem: &'a RemoteMem, base: u64) -> Option<Self> {
        let ehdr: Elf64Ehdr = mem.read_val(base).ok()?;
        if ehdr.e_ident[..4] != ELFMAG
            || ehdr.e_ident[4] != ELFCLASS64
            || ehdr.e_ident[5] != ELFDATA2LSB
            || ehdr.e_machine != EXPECTED_MACHINE
        {
            return None;
        }
        if ehdr.e_phentsize < size_of::<Elf64Phdr>() as u16 || ehdr.e_phnum == 0 {
            return None;
        }

        let mut min_vaddr: Option<u64> = None;
        let mut dyn_vaddr: Option<(u64, u64)> = None;

        for i in 0..ehdr.e_phnum as u64 {
            let phdr_addr = base
                .checked_add(ehdr.e_phoff)?
                .checked_add(i * ehdr.e_phentsize as u64)?;
            let phdr: Elf64Phdr = mem.read_val(phdr_addr).ok()?;
            match phdr.p_type {
                PT_LOAD => {
                    // First PT_LOAD mapped at file offset 0 determines the load bias.
                    if phdr.p_offset == 0 && min_vaddr.is_none() {
                        min_vaddr = Some(phdr.p_vaddr);
                    }
                }
                PT_DYNAMIC => {
                    dyn_vaddr = Some((phdr.p_vaddr, phdr.p_memsz));
                }
                _ => {}
            }
        }

        let load_bias = base.wrapping_sub(min_vaddr.unwrap_or(0));
        let (dyn_rva, dyn_memsz) = dyn_vaddr?;
        if dyn_memsz == 0 {
            return None;
        }

        let dyn_addr = load_bias.wrapping_add(dyn_rva);
        let entry_size = size_of::<Elf64Dyn>() as u64;
        let max_entries = dyn_memsz / entry_size;

        let mut symtab = None;
        let mut strtab = None;
        let mut syment = None;
        let mut hash = None;
        let mut gnu_hash = None;

        for i in 0..max_entries {
            let dyn_ent: Elf64Dyn = mem.read_val(dyn_addr.wrapping_add(i * entry_size)).ok()?;
            match dyn_ent.d_tag {
                DT_NULL => break,
                DT_SYMTAB => symtab = Some(dyn_ent.d_val),
                DT_STRTAB => strtab = Some(dyn_ent.d_val),
                DT_SYMENT => syment = Some(dyn_ent.d_val),
                DT_HASH => hash = Some(dyn_ent.d_val),
                DT_GNU_HASH => gnu_hash = Some(dyn_ent.d_val),
                _ => {}
            }
        }

        // Dynamic loaders relocate DT_* pointers in place on glibc, whereas musl
        // leaves some as unrelocated offsets relative to the load bias.
        let fixup = |val: u64| {
            if val < base {
                load_bias.wrapping_add(val)
            } else {
                val
            }
        };

        let symtab = fixup(symtab?);
        let strtab = fixup(strtab?);
        let syment = syment?;
        if syment < size_of::<Elf64Sym>() as u64 {
            return None;
        }

        Some(Self {
            mem,
            load_bias,
            symtab,
            strtab,
            syment,
            hash: hash.map(fixup),
            gnu_hash: gnu_hash.map(fixup),
        })
    }

    fn dlsym(&self, name: &str) -> Option<u64> {
        if let Some(gnu_hash) = self.gnu_hash
            && let Some(addr) = self.lookup_gnu_hash(gnu_hash, name)
        {
            return Some(addr);
        }
        if let Some(sysv_hash) = self.hash
            && let Some(addr) = self.lookup_sysv_hash(sysv_hash, name)
        {
            return Some(addr);
        }
        self.lookup_linear(name)
    }

    fn lookup_gnu_hash(&self, addr: u64, name: &str) -> Option<u64> {
        let hdr: GnuHashHeader = self.mem.read_val(addr).ok()?;
        if hdr.nbuckets == 0 || hdr.bloom_size == 0 {
            return None;
        }

        let hash = gnu_hash(name.as_bytes());
        let bloom_addr = addr + size_of::<GnuHashHeader>() as u64;
        let buckets_addr = bloom_addr + hdr.bloom_size as u64 * 8;
        let chains_addr = buckets_addr + hdr.nbuckets as u64 * 4;

        let word_idx = (hash as u64 / 64) % hdr.bloom_size as u64;
        let bloom_word: u64 = self.mem.read_val(bloom_addr + word_idx * 8).ok()?;
        let mask = (1u64 << (hash % 64)) | (1u64 << ((hash >> hdr.bloom_shift) % 64));
        if (bloom_word & mask) != mask {
            return None;
        }

        let bucket_idx = (hash % hdr.nbuckets) as u64;
        let mut sym_idx: u32 = self.mem.read_val(buckets_addr + bucket_idx * 4).ok()?;
        if sym_idx < hdr.symoffset {
            return None;
        }

        loop {
            let chain_entry: u32 = self
                .mem
                .read_val(chains_addr + (sym_idx - hdr.symoffset) as u64 * 4)
                .ok()?;
            if (chain_entry | 1) == (hash | 1)
                && let Some(addr) = self.match_sym(sym_idx, name)
            {
                return Some(addr);
            }
            if (chain_entry & 1) != 0 {
                return None;
            }
            sym_idx = sym_idx.checked_add(1)?;
        }
    }

    fn lookup_sysv_hash(&self, addr: u64, name: &str) -> Option<u64> {
        let header: [u32; 2] = self.mem.read_val(addr).ok()?;
        let nbuckets = header[0];
        let nchains = header[1];
        if nbuckets == 0 || nchains == 0 {
            return None;
        }

        let buckets_addr = addr + 8;
        let chains_addr = buckets_addr + nbuckets as u64 * 4;

        let hash = sysv_hash(name.as_bytes());
        let mut sym_idx: u32 = self
            .mem
            .read_val(buckets_addr + (hash % nbuckets) as u64 * 4)
            .ok()?;

        let mut steps = 0;
        while sym_idx != 0 && sym_idx < nchains && steps < nchains {
            if let Some(addr) = self.match_sym(sym_idx, name) {
                return Some(addr);
            }
            sym_idx = self.mem.read_val(chains_addr + sym_idx as u64 * 4).ok()?;
            steps += 1;
        }
        None
    }

    // Fallback for binaries without usable hash tables when strtab follows symtab.
    fn lookup_linear(&self, name: &str) -> Option<u64> {
        if self.strtab <= self.symtab {
            return None;
        }
        let count = (self.strtab - self.symtab) / self.syment;
        for idx in 0..count {
            if let Some(addr) = self.match_sym(idx as u32, name) {
                return Some(addr);
            }
        }
        None
    }

    fn match_sym(&self, idx: u32, expected: &str) -> Option<u64> {
        let sym_addr = self.symtab.wrapping_add(idx as u64 * self.syment);
        let sym: Elf64Sym = self.mem.read_val(sym_addr).ok()?;
        if sym.st_name == 0 || sym.st_value == 0 || sym.st_shndx == 0 {
            return None;
        }
        let expected_bytes = expected.as_bytes();
        let mut buf = vec![0u8; expected_bytes.len() + 1];
        self.mem
            .read_bytes(self.strtab.wrapping_add(sym.st_name as u64), &mut buf)
            .ok()?;
        if &buf[..expected_bytes.len()] == expected_bytes && buf[expected_bytes.len()] == 0 {
            Some(self.load_bias.wrapping_add(sym.st_value))
        } else {
            None
        }
    }
}

fn gnu_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 5381;
    for &b in name {
        h = h.wrapping_mul(33).wrapping_add(b as u32);
    }
    h
}

fn sysv_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &b in name {
        h = (h << 4).wrapping_add(b as u32);
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

pub fn find_remote_libc(
    mem: &RemoteMem,
    pid: u32,
    hijack_symbol: &str,
    mailbox_symbol: &str,
) -> Result<RemoteLibc> {
    let maps_path = PathBuf::from(format!("/proc/{pid}/maps"));
    let file = File::open(&maps_path).map_err(|source| Error::Io {
        path: maps_path.clone(),
        source,
    })?;
    let reader = BufReader::new(file);

    for line in reader.lines() {
        let line = line.map_err(|source| Error::Io {
            path: maps_path.clone(),
            source,
        })?;
        let Some((base, offset, perms, path)) = parse_maps_line(&line) else {
            continue;
        };
        // ELF headers live at file offset 0 in readable mappings.
        if offset != 0 || !perms.starts_with('r') {
            continue;
        }
        let Some(elf) = RemoteElf::parse(mem, base) else {
            continue;
        };
        let Some(mailbox) = elf.dlsym(mailbox_symbol) else {
            continue;
        };
        let Some(hijack_fn) = elf.dlsym(hijack_symbol) else {
            continue;
        };
        let Some(dlopen) = elf
            .dlsym("dlopen")
            .or_else(|| elf.dlsym("__libc_dlopen_mode"))
        else {
            continue;
        };
        let Some(sprintf) = elf.dlsym("sprintf") else {
            continue;
        };
        return Ok(RemoteLibc {
            base,
            path: path.map(str::to_owned),
            mailbox,
            hijack_fn,
            dlopen,
            sprintf,
        });
    }

    Err(Error::LibcNotFound {
        symbol: hijack_symbol.to_owned(),
        mailbox: mailbox_symbol.to_owned(),
    })
}

fn parse_maps_line(line: &str) -> Option<(u64, u64, &str, Option<&str>)> {
    let mut parts = line.split_whitespace();
    let range = parts.next()?;
    let perms = parts.next()?;
    let offset_hex = parts.next()?;
    let _dev = parts.next()?;
    let _inode = parts.next()?;
    let path = parts.next();

    let (start_hex, _end_hex) = range.split_once('-')?;
    let base = u64::from_str_radix(start_hex, 16).ok()?;
    let offset = u64::from_str_radix(offset_hex, 16).ok()?;
    Some((base, offset, perms, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_match_spec() {
        assert_eq!(gnu_hash(b""), 0x0000_1505);
        assert_eq!(gnu_hash(b"printf"), 0x156b_2bb8);
        assert_eq!(sysv_hash(b"malloc"), 0x0738_3353);
    }

    #[test]
    fn parses_maps_line() {
        let line = "7f1234000000-7f1234028000 r--p 00000000 08:01 12345 /usr/lib64/libc.so.6";
        let (base, offset, perms, path) = parse_maps_line(line).unwrap();
        assert_eq!(base, 0x7f12_3400_0000);
        assert_eq!(offset, 0);
        assert_eq!(perms, "r--p");
        assert_eq!(path, Some("/usr/lib64/libc.so.6"));
    }
}
