# linux_injector

A simple ptrace-less shared library injector for Linux (`x86_64` and `aarch64`).

## Building

```sh
cargo build --release
```

Cross-compiling for `aarch64` (using `rust-lld` with musl):

```sh
rustup target add aarch64-unknown-linux-musl
RUSTFLAGS="-C linker=rust-lld" cargo build --release --target aarch64-unknown-linux-musl
```

## Usage

```
linux_injector [OPTIONS] <COMMAND>
```

Subcommands:

- `dlopen <pid> <path>` — call `dlopen()` on a path visible to the target process (absolute path recommended, since the target's `LD_LIBRARY_PATH` is used otherwise).
- `memfd <pid> <file>` — copy a host shared library into a `memfd_create` descriptor inside the target process and `dlopen()` it.
- `shellcode <pid> <file>` — map and invoke raw position-independent shellcode in the target process. It runs on a hijacked thread at a 16-byte aligned address; place hooks or spawn a thread, then return.

Options:

- `--symbol <NAME>` — exported libc function to temporarily hijack (default: `malloc`). Must be called frequently, finish within `--settle-ms`, and have a body larger than the stage 1 stub (84 bytes on `x86_64`, 288 bytes on `aarch64`; single-instruction tail-call thunks such as musl's `malloc` wrapper are followed automatically).
- `--mailbox <NAME>` — exported writable 8-byte libc variable used temporarily as a spinlock/mailbox (default: `timezone`).
- `--settle-ms <MS>` — milliseconds to wait for in-flight calls to drain when patching code (default: `100`).
- `--timeout-ms <MS>` — optional timeout while waiting for the hijacked function to run.

The loader must have ptrace permissions for `<pid>` (required by the kernel to open `/proc/<pid>/mem`), though it never calls `ptrace`.

## Supported platforms

- Architectures: `x86_64` and `aarch64` Linux (same-arch loader and target).
- Libc: glibc and musl are supported for both the loader and the target process, including across container boundaries with mismatched libcs.
- `memfd` mode requires Linux 3.17+.

## License

[MIT License](LICENSE)
