use std::thread;
use std::time::{Duration, Instant};

use crate::arch::{self, Payload};
use crate::elf;
use crate::error::{Error, Result};
use crate::mem::RemoteMem;

pub struct InjectConfig<'a> {
    pub pid: u32,
    pub hijack_symbol: &'a str,
    pub mailbox_symbol: &'a str,
    pub settle: Duration,
    pub timeout: Option<Duration>,
}

pub fn inject(cfg: &InjectConfig<'_>, payload: &Payload<'_>) -> Result<()> {
    println!("Attaching via /proc/{}/mem...", cfg.pid);
    let mem = RemoteMem::open(cfg.pid)?;

    let mut libc = elf::find_remote_libc(&mem, cfg.pid, cfg.hijack_symbol, cfg.mailbox_symbol)?;
    libc.hijack_fn = arch::resolve_hijack_entry(&mem, libc.hijack_fn)?;
    let libc_label = libc.path.as_deref().unwrap_or("<anonymous>");
    println!(
        "Remote libc at {:#x} ({libc_label}): {}={:#x}, {}={:#x}, dlopen={:#x}",
        libc.base, cfg.hijack_symbol, libc.hijack_fn, cfg.mailbox_symbol, libc.mailbox, libc.dlopen
    );

    let stage2 = arch::build_stage2(payload, &libc)?;
    let stage1 = arch::build_stage1(libc.hijack_fn, libc.mailbox, stage2.len())?;

    let mut orig_code = vec![0u8; stage1.len()];
    mem.read_bytes(libc.hijack_fn, &mut orig_code)?;
    let orig_mailbox: u64 = mem.read_val(libc.mailbox)?;

    mem.write_val(libc.mailbox, &0u64)?;
    let check: u64 = mem.read_val(libc.mailbox)?;
    if check != 0 {
        return Err(Error::MailboxNotWritable {
            addr: libc.mailbox,
            read_back: check,
        });
    }

    mem.write_code(libc.hijack_fn, &stage1, cfg.settle)?;
    println!(
        "Stage 1 written ({} bytes), waiting for `{}` call...",
        stage1.len(),
        cfg.hijack_symbol
    );

    let scratch_addr = wait_for_mailbox(&mem, libc.mailbox, cfg.hijack_symbol, cfg.timeout);

    // Always restore the hijacked function and mailbox before surfacing an error
    // or proceeding to stage 2.
    let restore_res = restore_hijack(&mem, libc.hijack_fn, &orig_code, libc.mailbox, orig_mailbox, cfg.settle);

    let scratch_addr = scratch_addr?;
    restore_res?;

    println!("Stage 1 ran, scratch mapping at {scratch_addr:#x}");

    // Stage 1 parked the winning thread on `PARK_INSN` at `scratch_addr`, so
    // writing the tail first and overwriting the entry instruction last releases it.
    let park_len = arch::PARK_INSN.len();
    mem.write_bytes(scratch_addr + park_len as u64, &stage2[park_len..])?;
    mem.write_bytes(scratch_addr, &stage2[..park_len])?;

    println!("Stage 2 written ({} bytes). Done!", stage2.len());
    Ok(())
}

fn wait_for_mailbox(
    mem: &RemoteMem,
    mailbox_addr: u64,
    symbol: &str,
    timeout: Option<Duration>,
) -> Result<u64> {
    let start = Instant::now();
    loop {
        let val: u64 = mem.read_val(mailbox_addr)?;
        if (val & 1) != 0 && (val & !1) != 0 {
            let addr = val & !1;
            // Linux mmap returns negated errno in the top 4096 addresses on failure.
            if addr >= (-4096i64) as u64 {
                return Err(Error::RemoteMmapFailed(-(addr as i64)));
            }
            return Ok(addr);
        }
        if let Some(limit) = timeout
            && start.elapsed() >= limit
        {
            return Err(Error::Timeout {
                symbol: symbol.to_owned(),
            });
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn restore_hijack(
    mem: &RemoteMem,
    fn_addr: u64,
    orig_code: &[u8],
    mailbox_addr: u64,
    orig_mailbox: u64,
    settle: Duration,
) -> Result<()> {
    // Park incoming calls before restoring the mailbox so no new thread wins
    // the spinlock after we restore it.
    mem.write_bytes(fn_addr, arch::PARK_INSN)?;
    thread::sleep(settle);
    mem.write_val(mailbox_addr, &orig_mailbox)?;
    mem.write_bytes(fn_addr + arch::PARK_INSN.len() as u64, &orig_code[arch::PARK_INSN.len()..])?;
    mem.write_bytes(fn_addr, &orig_code[..arch::PARK_INSN.len()])
}
