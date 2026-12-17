mod arch;
mod elf;
mod error;
mod inject;
mod mem;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};

use crate::arch::Payload;
use crate::error::{Error, Result};
use crate::inject::InjectConfig;

#[derive(Parser)]
#[command(
    name = "linux_injector",
    version,
    about = "A simple ptrace-less shared library injector for Linux"
)]
struct Cli {
    /// Exported libc function to temporarily hijack. Must be called frequently,
    /// return quickly, and be larger than the stage 1 stub.
    #[arg(long, global = true, default_value = "malloc")]
    symbol: String,

    /// Exported writable 8-byte libc variable used as a temporary spinlock/mailbox.
    #[arg(long, global = true, default_value = "timezone")]
    mailbox: String,

    /// Milliseconds to wait for in-flight calls to drain when patching code.
    #[arg(long, global = true, default_value_t = 100)]
    settle_ms: u64,

    /// Optional timeout in milliseconds while waiting for the hijacked function to run.
    #[arg(long, global = true)]
    timeout_ms: Option<u64>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Call dlopen() on a path visible to the target process.
    Dlopen {
        /// Target process ID.
        pid: u32,
        /// Library path (absolute path recommended).
        path: String,
    },
    /// Copy a shared library into a memfd inside the target process and dlopen() it.
    /// Works across container boundaries.
    Memfd {
        /// Target process ID.
        pid: u32,
        /// Path to the shared library on the host.
        file: PathBuf,
    },
    /// Map and invoke raw position-independent shellcode in the target process.
    Shellcode {
        /// Target process ID.
        pid: u32,
        /// Path to the raw shellcode binary on the host.
        file: PathBuf,
    },
}

fn read_file(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn run(cli: Cli) -> Result<()> {
    let settle = Duration::from_millis(cli.settle_ms);
    let timeout = cli.timeout_ms.map(Duration::from_millis);

    match cli.command {
        Command::Dlopen { pid, path } => {
            let cfg = InjectConfig {
                pid,
                hijack_symbol: &cli.symbol,
                mailbox_symbol: &cli.mailbox,
                settle,
                timeout,
            };
            inject::inject(&cfg, &Payload::DlopenPath(&path))
        }
        Command::Memfd { pid, file } => {
            let bytes = read_file(&file)?;
            let cfg = InjectConfig {
                pid,
                hijack_symbol: &cli.symbol,
                mailbox_symbol: &cli.mailbox,
                settle,
                timeout,
            };
            inject::inject(&cfg, &Payload::MemfdDlopen(&bytes))
        }
        Command::Shellcode { pid, file } => {
            let bytes = read_file(&file)?;
            let cfg = InjectConfig {
                pid,
                hijack_symbol: &cli.symbol,
                mailbox_symbol: &cli.mailbox,
                settle,
                timeout,
            };
            inject::inject(&cfg, &Payload::RawShellcode(&bytes))
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
