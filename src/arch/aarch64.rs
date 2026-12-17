use std::arch::global_asm;

use zerocopy::{Immutable, IntoBytes};

use super::{RTLD_NOW, round_up_page};
use crate::elf::RemoteLibc;
use crate::error::{Error, Result};

// `b .` (0x14000000): 4-byte self-branch spinning any thread entering a patched entry.
pub const PARK_INSN: &[u8] = &0x1400_0000u32.to_le_bytes();

global_asm!(
    r#"
.section .rodata

// Stage 1: hijacks a hot libc function, grabs a spinlock in the mailbox
// variable (bit 0) via LL/SC, calls mmap(RWX) for stage 2, publishes (addr | 1)
// in the mailbox, writes a tiny data-polling wait trampoline into the last 64
// bytes of the scratch mapping, and branches there.
//
// Moving the wait loop off the hijacked function lets the loader restore the
// original libc function immediately without overwriting instructions the
// winning thread is still executing. Polling data memory (first word of the
// scratch page becoming non-zero) rather than spinning on a self-branch avoids
// stale I-cache entries on AArch64 hardware and stale TBs under QEMU.
//
// Literal pool at the end holds the mailbox address and rounded allocation length.
.balign 4
.globl inj_stage1_begin
.globl inj_stage1_mailbox_lit
.globl inj_stage1_alloclen_lit
.globl inj_stage1_end

inj_stage1_begin:
    // Save caller-saved GP registers (x0..x18) and x30 (LR) on a 16-byte aligned frame.
    stp x0,  x1,  [sp, #-160]!
    stp x2,  x3,  [sp, #16]
    stp x4,  x5,  [sp, #32]
    stp x6,  x7,  [sp, #48]
    stp x8,  x9,  [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x30, [sp, #144]

    ldr x9, inj_stage1_mailbox_lit
.Lspin:
    ldaxr x10, [x9]
    tbnz x10, #0, .Lspin
    orr x11, x10, #1
    stlxr w12, x11, [x9]
    cbnz w12, .Lspin

    // mmap(NULL, alloc_len, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)
    mov x0, #0
    ldr x1, inj_stage1_alloclen_lit
    mov x2, #7
    mov x3, #0x22
    mov x4, #-1
    mov x5, #0
    mov x8, #222            // __NR_mmap
    svc #0

    // Copy the wait-and-flush trampoline into the last 96 bytes of the scratch
    // mapping (build_stage1 reserves 96 bytes of tail slack).
    ldr x1, inj_stage1_alloclen_lit
    sub x10, x1, #96
    add x10, x0, x10        // dst = scratch_end - 96
    adr x11, .Ltrampoline_begin
    ldp x12, x13, [x11, #0]
    stp x12, x13, [x10, #0]
    ldp x12, x13, [x11, #16]
    stp x12, x13, [x10, #16]
    ldp x12, x13, [x11, #32]
    stp x12, x13, [x10, #32]
    ldp x12, x13, [x11, #48]
    stp x12, x13, [x10, #48]
    ldp x12, x13, [x11, #64]
    stp x12, x13, [x10, #64]

    dc cvau, x10
    add x12, x10, #64
    dc cvau, x12
    dsb ish
    ic ivau, x10
    ic ivau, x12
    dsb ish
    isb

    // Publish (addr | 1) with release semantics; bit 0 keeps other threads spinning.
    orr x11, x0, #1
    stlr x11, [x9]

    // Jump to the trampoline (x0 = scratch base, x1 = alloc_len).
    br x10

// Runs at scratch_end - 96: spins on [x0] != 0, flushes I/D cache for [x0, x0+x1-96),
// then jumps to x0 (stage 2 entry). 19 instructions (76 bytes <= 80 bytes copied).
.balign 4
.Ltrampoline_begin:
    ldar w10, [x0]
    cbz w10, .Ltrampoline_begin
    sub x11, x1, #96
    add x11, x0, x11
    mov x12, x0
.Ltramp_dc:
    dc cvau, x12
    add x12, x12, #64
    cmp x12, x11
    b.lo .Ltramp_dc
    dsb ish
    mov x12, x0
.Ltramp_ic:
    ic ivau, x12
    add x12, x12, #64
    cmp x12, x11
    b.lo .Ltramp_ic
    dsb ish
    isb
    br x0

.balign 8
inj_stage1_mailbox_lit:
    .quad 0
inj_stage1_alloclen_lit:
    .quad 0
inj_stage1_end:

// Stage 2 (mode: dlopen by path).
// Layout after inj_stage2_dlopen_end: DlopenParams followed by NUL-terminated path.
.balign 16
.globl inj_stage2_dlopen_begin
.globl inj_stage2_dlopen_end

inj_stage2_dlopen_begin:
    nop                     // non-zero entry signals stage 1 trampoline that stage 2 is ready
    isb

    // Invalidate I-cache for the restored hijacked function (stage 1 was restored
    // via /proc/<pid>/mem while the target held stale I-cache lines for it).
    ldr x10, inj_stage2_dlopen_end + 8
    ldr x11, inj_stage2_dlopen_end + 24
    add x11, x10, x11
    mov x12, x10
.Ldlopen_ic:
    ic ivau, x12
    add x12, x12, #64
    cmp x12, x11
    b.lo .Ldlopen_ic
    dsb ish
    isb

    adr x0, inj_stage2_dlopen_end + 32
    ldr x1, inj_stage2_dlopen_end + 16
    ldr x16, inj_stage2_dlopen_end + 0
    blr x16

    ldp x18, x30, [sp, #144]
    ldp x16, x17, [sp, #128]
    // Reload x16 after restoring the frame; x16 is IP0 (intra-procedure-call scratch).
    ldr x16, inj_stage2_dlopen_end + 8
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8,  x9,  [sp, #64]
    ldp x6,  x7,  [sp, #48]
    ldp x4,  x5,  [sp, #32]
    ldp x2,  x3,  [sp, #16]
    ldp x0,  x1,  [sp], #160

    br x16

.balign 16
inj_stage2_dlopen_end:

// Stage 2 (mode: memfd + dlopen).
// Layout after inj_stage2_memfd_end: MemfdParams followed by raw ELF bytes.
.balign 16
.globl inj_stage2_memfd_begin
.globl inj_stage2_memfd_end

inj_stage2_memfd_begin:
    nop
    isb

    // Invalidate I-cache for the restored hijacked function before calling into libc.
    ldr x10, inj_stage2_memfd_end + 16
    ldr x11, inj_stage2_memfd_end + 40
    add x11, x10, x11
    mov x12, x10
.Lmemfd_ic:
    ic ivau, x12
    add x12, x12, #64
    cmp x12, x11
    b.lo .Lmemfd_ic
    dsb ish
    isb

    stp x19, x20, [sp, #-32]!
    stp x21, x22, [sp, #16]

    adr x0, .Lmemfd_name
    mov x1, #0              // flags = 0
    mov x8, #279            // __NR_memfd_create
    svc #0
    tbnz x0, #63, .Lmemfd_done
    mov x19, x0             // fd

    adr x20, inj_stage2_memfd_end + 48        // buf
    ldr x21, inj_stage2_memfd_end + 32        // remaining
.Lmemfd_write_loop:
    cbz x21, .Lmemfd_write_done
    mov x0, x19
    mov x1, x20
    mov x2, x21
    mov x8, #64             // __NR_write
    svc #0
    cmp x0, #0
    b.le .Lmemfd_write_done
    add x20, x20, x0
    sub x21, x21, x0
    b .Lmemfd_write_loop

.Lmemfd_write_done:
    adr x0, .Lmemfd_path_buf
    adr x1, .Lmemfd_fmt
    mov x2, x19
    ldr x16, inj_stage2_memfd_end + 8         // sprintf
    blr x16

    adr x0, .Lmemfd_path_buf
    ldr x1, inj_stage2_memfd_end + 24         // flags
    ldr x16, inj_stage2_memfd_end + 0         // dlopen
    blr x16

    mov x0, x19
    mov x8, #57             // __NR_close
    svc #0

.Lmemfd_done:
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #32

    ldp x18, x30, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldr x16, inj_stage2_memfd_end + 16
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8,  x9,  [sp, #64]
    ldp x6,  x7,  [sp, #48]
    ldp x4,  x5,  [sp, #32]
    ldp x2,  x3,  [sp, #16]
    ldp x0,  x1,  [sp], #160

    br x16

.Lmemfd_fmt:
    .ascii "/proc/self/fd/%lu"
.Lmemfd_name:
    .byte 0
.Lmemfd_path_buf:
    .fill 32, 1, 0

.balign 16
inj_stage2_memfd_end:

// Stage 2 (mode: raw shellcode).
// Layout after inj_stage2_raw_end: RawParams (16 bytes) followed by user shellcode.
.balign 16
.globl inj_stage2_raw_begin
.globl inj_stage2_raw_end

inj_stage2_raw_begin:
    nop
    isb

    // Invalidate I-cache for the restored hijacked function.
    ldr x10, inj_stage2_raw_end + 0
    ldr x11, inj_stage2_raw_end + 8
    add x11, x10, x11
    mov x12, x10
.Lraw_ic:
    ic ivau, x12
    add x12, x12, #64
    cmp x12, x11
    b.lo .Lraw_ic
    dsb ish
    isb

    bl inj_stage2_raw_end + 16

    ldp x18, x30, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldr x16, inj_stage2_raw_end + 0
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8,  x9,  [sp, #64]
    ldp x6,  x7,  [sp, #48]
    ldp x4,  x5,  [sp, #32]
    ldp x2,  x3,  [sp, #16]
    ldp x0,  x1,  [sp], #160

    br x16

.balign 16
inj_stage2_raw_end:
"#
);

unsafe extern "C" {
    static inj_stage1_begin: u8;
    static inj_stage1_mailbox_lit: u8;
    static inj_stage1_alloclen_lit: u8;
    static inj_stage1_end: u8;

    static inj_stage2_dlopen_begin: u8;
    static inj_stage2_dlopen_end: u8;

    static inj_stage2_memfd_begin: u8;
    static inj_stage2_memfd_end: u8;

    static inj_stage2_raw_begin: u8;
    static inj_stage2_raw_end: u8;
}

fn sym_slice(begin: *const u8, end: *const u8) -> &'static [u8] {
    let len = end as usize - begin as usize;
    unsafe { std::slice::from_raw_parts(begin, len) }
}

// Follows unconditional `b <imm26>` tail-call thunks (e.g. musl's 4-byte `malloc`
// wrapper) so stage 1 lands in the real function body instead of clobbering adjacent functions.
pub fn resolve_hijack_entry(mem: &crate::mem::RemoteMem, mut addr: u64) -> Result<u64> {
    for _ in 0..8 {
        let word: u32 = mem.read_val(addr)?;
        // Unconditional branch `b`: top 6 bits == 0b000101.
        if (word >> 26) == 0b000101 {
            let imm26 = ((word & 0x03ff_ffff) as i32) << 6 >> 6;
            addr = addr.wrapping_add((imm26 as i64 * 4) as u64);
        } else {
            break;
        }
    }
    Ok(addr)
}

fn stage1_len() -> usize {
    sym_slice(&raw const inj_stage1_begin, &raw const inj_stage1_end).len()
}

// Tail slack reserved at the end of the scratch mapping for the stage 1 wait trampoline.
const TRAMPOLINE_RESERVE: usize = 96;

pub fn build_stage1(_target_addr: u64, mailbox_addr: u64, alloc_len: usize) -> Result<Vec<u8>> {
    let total_len = alloc_len
        .checked_add(TRAMPOLINE_RESERVE)
        .ok_or(Error::PayloadTooLarge(alloc_len))?;
    let aligned_len = round_up_page(total_len)? as u64;

    let begin = &raw const inj_stage1_begin as usize;
    let mailbox_off = &raw const inj_stage1_mailbox_lit as usize - begin;
    let alloclen_off = &raw const inj_stage1_alloclen_lit as usize - begin;

    let mut buf = sym_slice(&raw const inj_stage1_begin, &raw const inj_stage1_end).to_vec();
    buf[mailbox_off..mailbox_off + 8].copy_from_slice(&mailbox_addr.to_le_bytes());
    buf[alloclen_off..alloclen_off + 8].copy_from_slice(&aligned_len.to_le_bytes());
    Ok(buf)
}

#[repr(C)]
#[derive(IntoBytes, Immutable)]
struct DlopenParams {
    dlopen: u64,
    old_fn: u64,
    flags: u64,
    restore_len: u64,
}

#[repr(C)]
#[derive(IntoBytes, Immutable)]
struct MemfdParams {
    dlopen: u64,
    sprintf: u64,
    old_fn: u64,
    flags: u64,
    data_len: u64,
    restore_len: u64,
}

#[repr(C)]
#[derive(IntoBytes, Immutable)]
struct RawParams {
    old_fn: u64,
    restore_len: u64,
}

pub fn build_dlopen_path(path: &str, libc: &RemoteLibc) -> Result<Vec<u8>> {
    if path.as_bytes().contains(&0) {
        return Err(Error::InteriorNul);
    }
    let stub = sym_slice(
        &raw const inj_stage2_dlopen_begin,
        &raw const inj_stage2_dlopen_end,
    );
    let params = DlopenParams {
        dlopen: libc.dlopen,
        old_fn: libc.hijack_fn,
        flags: RTLD_NOW,
        restore_len: stage1_len() as u64,
    };
    let mut out = Vec::with_capacity(stub.len() + size_of::<DlopenParams>() + path.len() + 1);
    out.extend_from_slice(stub);
    out.extend_from_slice(params.as_bytes());
    out.extend_from_slice(path.as_bytes());
    out.push(0);
    Ok(out)
}

pub fn build_memfd_dlopen(data: &[u8], libc: &RemoteLibc) -> Result<Vec<u8>> {
    let stub = sym_slice(
        &raw const inj_stage2_memfd_begin,
        &raw const inj_stage2_memfd_end,
    );
    let params = MemfdParams {
        dlopen: libc.dlopen,
        sprintf: libc.sprintf,
        old_fn: libc.hijack_fn,
        flags: RTLD_NOW,
        data_len: data.len() as u64,
        restore_len: stage1_len() as u64,
    };
    let mut out = Vec::with_capacity(stub.len() + size_of::<MemfdParams>() + data.len());
    out.extend_from_slice(stub);
    out.extend_from_slice(params.as_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

pub fn build_raw_shellcode(code: &[u8], libc: &RemoteLibc) -> Vec<u8> {
    let stub = sym_slice(
        &raw const inj_stage2_raw_begin,
        &raw const inj_stage2_raw_end,
    );
    let params = RawParams {
        old_fn: libc.hijack_fn,
        restore_len: stage1_len() as u64,
    };
    let mut out = Vec::with_capacity(stub.len() + size_of::<RawParams>() + code.len());
    out.extend_from_slice(stub);
    out.extend_from_slice(params.as_bytes());
    out.extend_from_slice(code);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage1_patches_literals() {
        let len = stage1_len();
        assert_eq!(len % 4, 0);
        let code = build_stage1(0, 0xdead_beef_cafe_0000, 0x2500).unwrap();
        assert_eq!(code.len(), len);

        let begin = &raw const inj_stage1_begin as usize;
        let mailbox_off = &raw const inj_stage1_mailbox_lit as usize - begin;
        let alloclen_off = &raw const inj_stage1_alloclen_lit as usize - begin;
        assert_eq!(
            u64::from_le_bytes(code[mailbox_off..mailbox_off + 8].try_into().unwrap()),
            0xdead_beef_cafe_0000
        );
        assert_eq!(
            u64::from_le_bytes(code[alloclen_off..alloclen_off + 8].try_into().unwrap()),
            0x3000
        );
    }
}
