use std::arch::global_asm;

use zerocopy::{Immutable, IntoBytes};

use super::{RTLD_NOW, round_up_page};
use crate::elf::RemoteLibc;
use crate::error::{Error, Result};

// `jmp $-2` (eb fe): spins any thread entering a patched code entry.
pub const PARK_INSN: &[u8] = &[0xeb, 0xfe];

global_asm!(
    r#"
.section .rodata

// Stage 1: hijacks a hot libc function, grabs a spinlock in the mailbox
// variable (bit 0), calls mmap(RWX) for stage 2, publishes (addr | 1) in the
// mailbox, and parks the winning thread on a self-jump at the start of the
// new mapping.
.globl inj_stage1_begin
.globl inj_stage1_lock_disp_end
.globl inj_stage1_len_imm_end
.globl inj_stage1_store_disp_end
.globl inj_stage1_end

inj_stage1_begin:
    lock bts qword ptr [rip + inj_stage1_begin], 0
inj_stage1_lock_disp_end:
    jc inj_stage1_begin

    push rax
    push rdi
    push rsi
    push rdx
    push r10
    push r8
    push r9
    push rcx
    push r11

    xor edi, edi            // addr   = NULL
    mov esi, 0x10000        // length = patched
inj_stage1_len_imm_end:
    mov edx, 7              // prot   = PROT_READ | PROT_WRITE | PROT_EXEC
    mov r10d, 0x22          // flags  = MAP_PRIVATE | MAP_ANONYMOUS
    mov r8, -1              // fd     = -1
    xor r9d, r9d            // offset = 0
    mov eax, 9              // __NR_mmap
    syscall

    mov rcx, rax
    or cl, 1                // keep other threads spinning on bit 0
    mov qword ptr [rip + inj_stage1_begin], rcx
inj_stage1_store_disp_end:

    // Park the winning thread on `jmp $-2` at the start of the scratch page.
    mov word ptr [rax], 0xfeeb
    jmp rax
inj_stage1_end:

// Stage 2 (mode: dlopen by path).
// Layout after inj_stage2_dlopen_end: DlopenParams followed by NUL-terminated path.
.balign 16
.globl inj_stage2_dlopen_begin
.globl inj_stage2_dlopen_end

inj_stage2_dlopen_begin:
    .2byte 0x9066           // 2-byte NOP unparks the thread left spinning by stage 1

    push rbp
    mov rbp, rsp
    and rsp, -16            // SysV ABI requires 16-byte stack alignment before call

    lea rdi, [rip + inj_stage2_dlopen_end + 24]
    mov rsi, qword ptr [rip + inj_stage2_dlopen_end + 16]
    call qword ptr [rip + inj_stage2_dlopen_end + 0]

    mov rsp, rbp
    pop rbp

    pop r11
    pop rcx
    pop r9
    pop r8
    pop r10
    pop rdx
    pop rsi
    pop rdi
    pop rax

    jmp qword ptr [rip + inj_stage2_dlopen_end + 8]

.balign 16
inj_stage2_dlopen_end:

// Stage 2 (mode: memfd + dlopen).
// Layout after inj_stage2_memfd_end: MemfdParams followed by raw ELF bytes.
.balign 16
.globl inj_stage2_memfd_begin
.globl inj_stage2_memfd_end

inj_stage2_memfd_begin:
    .2byte 0x9066

    push rbp
    mov rbp, rsp
    push rbx
    push r12
    push r13
    and rsp, -16

    lea rdi, [rip + .Lmemfd_name]
    xor esi, esi            // flags = 0
    mov eax, 319            // __NR_memfd_create
    syscall
    test rax, rax
    js .Lmemfd_done
    mov rbx, rax            // fd

    lea r12, [rip + inj_stage2_memfd_end + 40]        // buf
    mov r13, qword ptr [rip + inj_stage2_memfd_end + 32] // remaining
.Lmemfd_write_loop:
    test r13, r13
    jz .Lmemfd_write_done
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    mov eax, 1              // __NR_write
    syscall
    cmp rax, 0
    jle .Lmemfd_write_done
    add r12, rax
    sub r13, rax
    jmp .Lmemfd_write_loop

.Lmemfd_write_done:
    lea rdi, [rip + .Lmemfd_path_buf]
    lea rsi, [rip + .Lmemfd_fmt]
    mov rdx, rbx
    xor eax, eax            // variadic ABI: 0 vector registers used
    call qword ptr [rip + inj_stage2_memfd_end + 8]   // sprintf

    lea rdi, [rip + .Lmemfd_path_buf]
    mov rsi, qword ptr [rip + inj_stage2_memfd_end + 24]
    call qword ptr [rip + inj_stage2_memfd_end + 0]   // dlopen

    mov rdi, rbx
    mov eax, 3              // __NR_close
    syscall

.Lmemfd_done:
    lea rsp, [rbp - 24]
    pop r13
    pop r12
    pop rbx
    pop rbp

    pop r11
    pop rcx
    pop r9
    pop r8
    pop r10
    pop rdx
    pop rsi
    pop rdi
    pop rax

    jmp qword ptr [rip + inj_stage2_memfd_end + 16]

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
    .2byte 0x9066

    push rbp
    mov rbp, rsp
    and rsp, -16

    call inj_stage2_raw_end + 16

    mov rsp, rbp
    pop rbp

    pop r11
    pop rcx
    pop r9
    pop r8
    pop r10
    pop rdx
    pop rsi
    pop rdi
    pop rax

    jmp qword ptr [rip + inj_stage2_raw_end + 0]

.balign 16
inj_stage2_raw_end:
"#
);

unsafe extern "C" {
    static inj_stage1_begin: u8;
    static inj_stage1_lock_disp_end: u8;
    static inj_stage1_len_imm_end: u8;
    static inj_stage1_store_disp_end: u8;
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

// Follows unconditional relative jumps (e.g. musl's 5-byte `malloc` -> `__libc_malloc`
// thunk) so stage 1 lands in the real function body instead of clobbering adjacent functions.
pub fn resolve_hijack_entry(mem: &crate::mem::RemoteMem, mut addr: u64) -> Result<u64> {
    for _ in 0..8 {
        let mut insn = [0u8; 5];
        mem.read_bytes(addr, &mut insn)?;
        if insn[0] == 0xe9 {
            let rel = i32::from_le_bytes(insn[1..5].try_into().unwrap()) as i64;
            addr = addr.wrapping_add(5).wrapping_add(rel as u64);
        } else {
            break;
        }
    }
    Ok(addr)
}

#[cfg(test)]
pub fn stage1_len() -> usize {
    sym_slice(&raw const inj_stage1_begin, &raw const inj_stage1_end).len()
}

pub fn build_stage1(target_addr: u64, mailbox_addr: u64, alloc_len: usize) -> Result<Vec<u8>> {
    let aligned_len = round_up_page(alloc_len)?;
    let delta = mailbox_addr.wrapping_sub(target_addr) as i64;
    let delta_i32 = i32::try_from(delta).map_err(|_| Error::DisplacementOutOfRange {
        target: target_addr,
        mailbox: mailbox_addr,
        delta,
    })?;

    let begin = &raw const inj_stage1_begin as usize;
    let lock_disp_end = &raw const inj_stage1_lock_disp_end as usize - begin;
    let len_imm_end = &raw const inj_stage1_len_imm_end as usize - begin;
    let store_disp_end = &raw const inj_stage1_store_disp_end as usize - begin;

    let mut buf = sym_slice(&raw const inj_stage1_begin, &raw const inj_stage1_end).to_vec();

    // `lock bts qword ptr [rip + disp32], imm8`: disp32 precedes the 1-byte immediate.
    patch_rel32(&mut buf, lock_disp_end - 5, delta_i32)?;
    // `mov esi, imm32`: imm32 occupies the last 4 bytes.
    buf[len_imm_end - 4..len_imm_end].copy_from_slice(&aligned_len.to_le_bytes());
    // `mov qword ptr [rip + disp32], rcx`: disp32 occupies the last 4 bytes.
    patch_rel32(&mut buf, store_disp_end - 4, delta_i32)?;

    Ok(buf)
}

fn patch_rel32(buf: &mut [u8], offset: usize, delta: i32) -> Result<()> {
    let orig = i32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap());
    let patched = orig.checked_add(delta).ok_or(Error::DisplacementOutOfRange {
        target: 0,
        mailbox: 0,
        delta: delta as i64,
    })?;
    buf[offset..offset + 4].copy_from_slice(&patched.to_le_bytes());
    Ok(())
}

#[repr(C)]
#[derive(IntoBytes, Immutable)]
struct DlopenParams {
    dlopen: u64,
    old_fn: u64,
    flags: u64,
}

#[repr(C)]
#[derive(IntoBytes, Immutable)]
struct MemfdParams {
    dlopen: u64,
    sprintf: u64,
    old_fn: u64,
    flags: u64,
    data_len: u64,
}

#[repr(C)]
#[derive(IntoBytes, Immutable)]
struct RawParams {
    old_fn: u64,
    _pad: u64,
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
        _pad: 0,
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
    fn stage1_fits_reasonably_and_patches_displacements() {
        let len = stage1_len();
        assert!(len <= 0x60, "stage1 unexpectedly large: {len:#x}");
        let code = build_stage1(0x7f00_0000_1000, 0x7f00_0010_0000, 0x2500).unwrap();
        assert_eq!(code.len(), len);

        let begin = &raw const inj_stage1_begin as usize;
        let len_end = &raw const inj_stage1_len_imm_end as usize - begin;
        let patched_len = u32::from_le_bytes(code[len_end - 4..len_end].try_into().unwrap());
        assert_eq!(patched_len, 0x3000);
    }

    #[test]
    fn stage1_rejects_out_of_range_delta() {
        let err = build_stage1(0x1000, 0x2_0000_1000, 0x1000).unwrap_err();
        assert!(matches!(err, Error::DisplacementOutOfRange { .. }));
    }
}
