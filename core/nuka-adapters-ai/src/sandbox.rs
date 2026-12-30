//! Linux `bwrap` + `prlimit` + cBPF `seccomp` sandbox runner implementing [`SandboxRunner`].
//!
//! Security invariants:
//! - Strict allowlist of 6 sandbox profiles with exact resource limits and seccomp modes.
//! - Rejects relative executable/bind paths, `..` traversal components, and NUL bytes.
//! - Compiles architecture-pinned Linux classic BPF (`AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64`)
//!   returning `SECCOMP_RET_ERRNO | EPERM` on disallowed syscalls.
//! - Passes `--unshare-all --unshare-net --die-with-parent --new-session --clearenv
//!   --cap-drop ALL --setenv PYTHONDONTWRITEBYTECODE 1 --setenv HF_HUB_OFFLINE 1 --seccomp <fd>`.
//! - Applies `prlimit --core=0 [--fsize=0] --nofile=256`, writes stdin on a dedicated thread
//!   (preventing pipe deadlocks), and caps stdout (`2 MiB`) and stderr (`64 KiB`) fail-closed.
//! - Cleans up temporary seccomp BPF files on drop. Zero `unsafe` code.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use nuka_domain::DomainError;
use nuka_ports::SandboxRunner;

/// Default maximum stdout bytes allowed from an isolated sandbox execution (2 MiB).
pub const DEFAULT_SANDBOX_MAX_STDOUT_BYTES: usize = 2 * 1024 * 1024;
/// Default execution timeout for an isolated sandbox process (30 seconds).
pub const DEFAULT_SANDBOX_TIMEOUT_MS: u64 = 30_000;
/// Maximum stderr bytes captured for diagnostics on non-zero exit (64 KiB).
#[cfg(target_os = "linux")]
const MAX_SANDBOX_STDERR_BYTES: usize = 64 * 1024;

// Linux classic BPF instruction opcodes.
const BPF_LD_W_ABS: u16 = 0x0020; // BPF_LD | BPF_W | BPF_ABS
const BPF_JMP_JEQ_K: u16 = 0x0015; // BPF_JMP | BPF_JEQ | BPF_K
const BPF_JMP_JGE_K: u16 = 0x0035; // BPF_JMP | BPF_JGE | BPF_K
const BPF_RET_K: u16 = 0x0006; // BPF_RET | BPF_K

// `struct seccomp_data` field offsets (little-endian layout for x86_64 and aarch64).
const SECCOMP_DATA_OFFSET_NR: u32 = 0;
const SECCOMP_DATA_OFFSET_ARCH: u32 = 4;
const SECCOMP_DATA_OFFSET_ARG0_LO: u32 = 16;
const SECCOMP_DATA_OFFSET_ARG0_HI: u32 = 20;

// Linux seccomp return actions, ABI masks, and audit architectures.
const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
const X32_SYSCALL_BIT: u32 = 0x4000_0000; // __X32_SYSCALL_BIT
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001; // SECCOMP_RET_ERRNO | EPERM (1)
const AF_UNIX_U32: u32 = 1;

/// Seccomp socket policy applied inside an isolated sandbox profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompMode {
    DenyAllSockets,
    AllowAfUnixOnly,
}

/// Target Linux CPU architecture for compiled classic BPF seccomp filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompArch {
    X86_64,
    Aarch64,
}

/// Resource limits bound to a [`SandboxProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxResourceLimits {
    pub memory_max_bytes: u64,
    pub tasks_max: u32,
    pub rlimit_core_bytes: u64,
    pub rlimit_fsize_zero: bool,
    pub max_stdout_bytes: usize,
    pub seccomp_mode: SeccompMode,
}

/// Strict allowlist of Nuka v5.4.0 sandbox profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SandboxProfile {
    RagNerWorker,
    DocIngestWorker,
    MediaBatchWorker,
    TtsWorker,
    McpClassA,
    WhisperCpp,
}

impl SandboxProfile {
    /// Parses an exact allowlisted sandbox profile name fail-closed.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "rag_ner_worker_py" => Ok(Self::RagNerWorker),
            "doc_ingest_worker_py" => Ok(Self::DocIngestWorker),
            "media_batch_worker_py" => Ok(Self::MediaBatchWorker),
            "nuka_tts_worker" => Ok(Self::TtsWorker),
            "mcp_class_a" => Ok(Self::McpClassA),
            "whisper_cpp" => Ok(Self::WhisperCpp),
            other => Err(DomainError::PolicyViolation(format!(
                "unknown sandbox profile `{other}`"
            ))),
        }
    }

    /// Returns the normative resource limits and seccomp mode for this profile.
    pub const fn limits(&self) -> SandboxResourceLimits {
        match self {
            Self::RagNerWorker => SandboxResourceLimits {
                memory_max_bytes: 4_831_838_208,
                tasks_max: 64,
                rlimit_core_bytes: 0,
                rlimit_fsize_zero: true,
                max_stdout_bytes: DEFAULT_SANDBOX_MAX_STDOUT_BYTES,
                seccomp_mode: SeccompMode::AllowAfUnixOnly,
            },
            Self::DocIngestWorker => SandboxResourceLimits {
                memory_max_bytes: 4_294_967_296,
                tasks_max: 64,
                rlimit_core_bytes: 0,
                rlimit_fsize_zero: false,
                max_stdout_bytes: DEFAULT_SANDBOX_MAX_STDOUT_BYTES,
                seccomp_mode: SeccompMode::AllowAfUnixOnly,
            },
            Self::MediaBatchWorker => SandboxResourceLimits {
                memory_max_bytes: 2_684_354_560,
                tasks_max: 32,
                rlimit_core_bytes: 0,
                rlimit_fsize_zero: true,
                max_stdout_bytes: DEFAULT_SANDBOX_MAX_STDOUT_BYTES,
                seccomp_mode: SeccompMode::DenyAllSockets,
            },
            Self::TtsWorker => SandboxResourceLimits {
                memory_max_bytes: 1_610_612_736,
                tasks_max: 32,
                rlimit_core_bytes: 0,
                rlimit_fsize_zero: true,
                max_stdout_bytes: DEFAULT_SANDBOX_MAX_STDOUT_BYTES,
                seccomp_mode: SeccompMode::AllowAfUnixOnly,
            },
            Self::McpClassA => SandboxResourceLimits {
                memory_max_bytes: 268_435_456,
                tasks_max: 16,
                rlimit_core_bytes: 0,
                rlimit_fsize_zero: true,
                max_stdout_bytes: DEFAULT_SANDBOX_MAX_STDOUT_BYTES,
                seccomp_mode: SeccompMode::DenyAllSockets,
            },
            Self::WhisperCpp => SandboxResourceLimits {
                memory_max_bytes: 2_147_483_648,
                tasks_max: 16,
                rlimit_core_bytes: 0,
                rlimit_fsize_zero: true,
                max_stdout_bytes: DEFAULT_SANDBOX_MAX_STDOUT_BYTES,
                seccomp_mode: SeccompMode::DenyAllSockets,
            },
        }
    }
}

struct SyscallNumbers {
    audit_arch: u32,
    socket: u32,
    socketpair: u32,
    connect: u32,
    ptrace: u32,
    bpf: u32,
    userfaultfd: u32,
    io_uring_setup: u32,
    io_uring_enter: u32,
    io_uring_register: u32,
}

const fn syscall_numbers(arch: SeccompArch) -> SyscallNumbers {
    match arch {
        SeccompArch::X86_64 => SyscallNumbers {
            audit_arch: AUDIT_ARCH_X86_64,
            socket: 41,
            socketpair: 53,
            connect: 42,
            ptrace: 101,
            bpf: 321,
            userfaultfd: 323,
            io_uring_setup: 425,
            io_uring_enter: 426,
            io_uring_register: 427,
        },
        SeccompArch::Aarch64 => SyscallNumbers {
            audit_arch: AUDIT_ARCH_AARCH64,
            socket: 198,
            socketpair: 199,
            connect: 203,
            ptrace: 117,
            bpf: 280,
            userfaultfd: 282,
            io_uring_setup: 425,
            io_uring_enter: 426,
            io_uring_register: 427,
        },
    }
}

fn push_insn(out: &mut Vec<u8>, code: u16, jt: u8, jf: u8, k: u32) {
    out.extend_from_slice(&code.to_ne_bytes());
    out.push(jt);
    out.push(jf);
    out.extend_from_slice(&k.to_ne_bytes());
}

/// Compiles a Linux classic BPF (`struct sock_filter`) seccomp program for `arch` and `mode`.
pub fn compile_seccomp_bpf(arch: SeccompArch, mode: SeccompMode) -> Vec<u8> {
    let sys = syscall_numbers(arch);
    let mut out = Vec::with_capacity(20 * 8);

    // 0: load seccomp_data.arch
    push_insn(&mut out, BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_OFFSET_ARCH);
    // 1: if arch == expected, skip EPERM (jump to 3); else fall through to 2
    push_insn(&mut out, BPF_JMP_JEQ_K, 1, 0, sys.audit_arch);
    // 2: arch mismatch -> EPERM
    push_insn(&mut out, BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM);
    // 3: load seccomp_data.nr
    push_insn(&mut out, BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_OFFSET_NR);

    let check_x32 = matches!(arch, SeccompArch::X86_64);

    match mode {
        SeccompMode::DenyAllSockets => {
            let blocked = [
                sys.socket,
                sys.socketpair,
                sys.connect,
                sys.ptrace,
                sys.bpf,
                sys.userfaultfd,
                sys.io_uring_setup,
                sys.io_uring_enter,
                sys.io_uring_register,
            ];
            let total_checks = blocked.len() + usize::from(check_x32);
            // After all checks: RET ALLOW at +total_checks, RET EPERM at +total_checks + 1.
            let mut dist_to_eperm = total_checks;
            if check_x32 {
                // Reject x32 ABI syscalls (nr >= __X32_SYSCALL_BIT) with EPERM.
                push_insn(
                    &mut out,
                    BPF_JMP_JGE_K,
                    dist_to_eperm as u8,
                    0,
                    X32_SYSCALL_BIT,
                );
                dist_to_eperm -= 1;
            }
            for sysno in blocked {
                push_insn(&mut out, BPF_JMP_JEQ_K, dist_to_eperm as u8, 0, sysno);
                dist_to_eperm -= 1;
            }
            debug_assert_eq!(dist_to_eperm, 0);
            push_insn(&mut out, BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW);
            push_insn(&mut out, BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM);
        }
        SeccompMode::AllowAfUnixOnly => {
            let blocked = [
                sys.connect,
                sys.ptrace,
                sys.bpf,
                sys.userfaultfd,
                sys.io_uring_setup,
                sys.io_uring_enter,
                sys.io_uring_register,
            ];
            // After all checks: 5 socket/AF_UNIX insns, then RET ALLOW, then RET EPERM.
            let total_checks = blocked.len() + usize::from(check_x32);
            let mut dist_to_eperm = total_checks + 5;
            if check_x32 {
                // Reject x32 ABI syscalls (nr >= __X32_SYSCALL_BIT) with EPERM.
                push_insn(
                    &mut out,
                    BPF_JMP_JGE_K,
                    dist_to_eperm as u8,
                    0,
                    X32_SYSCALL_BIT,
                );
                dist_to_eperm -= 1;
            }
            for sysno in blocked {
                push_insn(&mut out, BPF_JMP_JEQ_K, dist_to_eperm as u8, 0, sysno);
                dist_to_eperm -= 1;
            }
            debug_assert_eq!(dist_to_eperm, 5);
            // +0: if socket, inspect args[0] at +1; else jump to +5 (RET ALLOW)
            push_insn(&mut out, BPF_JMP_JEQ_K, 0, 4, sys.socket);
            // +1: load low 32 bits of args[0] (domain)
            push_insn(&mut out, BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_OFFSET_ARG0_LO);
            // +2: if args[0].lo == AF_UNIX, inspect high word at +3; else jump to +6 (RET EPERM)
            push_insn(&mut out, BPF_JMP_JEQ_K, 0, 3, AF_UNIX_U32);
            // +3: load high 32 bits of args[0] (must be zero)
            push_insn(&mut out, BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_OFFSET_ARG0_HI);
            // +4: if args[0].hi == 0, jump to +5 (RET ALLOW); else jump to +6 (RET EPERM)
            push_insn(&mut out, BPF_JMP_JEQ_K, 0, 1, 0);
            // +5: RET ALLOW
            push_insn(&mut out, BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW);
            // +6: RET EPERM
            push_insn(&mut out, BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM);
        }
    }

    out
}

/// Static executable binding configuration for a single [`SandboxProfile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxExecutableSpec {
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub ro_binds: Vec<(PathBuf, PathBuf)>,
}

fn validate_absolute_clean_path(path: &Path, label: &str) -> Result<(), DomainError> {
    let raw = path
        .to_str()
        .ok_or_else(|| DomainError::PolicyViolation(format!("{label} path must be valid UTF-8")))?;
    if raw.is_empty() {
        return Err(DomainError::PolicyViolation(format!(
            "{label} path must not be empty"
        )));
    }
    if raw.contains('\0') {
        return Err(DomainError::PolicyViolation(format!(
            "{label} path must not contain NUL bytes"
        )));
    }
    if !path.is_absolute() {
        return Err(DomainError::PolicyViolation(format!(
            "{label} path `{raw}` must be absolute"
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(DomainError::PolicyViolation(format!(
            "{label} path `{raw}` must not contain parent directory traversal"
        )));
    }
    Ok(())
}

/// Linux `bwrap` + `prlimit` + cBPF `seccomp` implementation of [`SandboxRunner`].
#[derive(Debug, Clone)]
pub struct LinuxBwrapSandboxRunner {
    profiles: BTreeMap<SandboxProfile, SandboxExecutableSpec>,
    timeout_ms: u64,
}

impl LinuxBwrapSandboxRunner {
    /// Validates every configured executable and read-only bind path fail-closed.
    pub fn new(
        profiles: BTreeMap<SandboxProfile, SandboxExecutableSpec>,
    ) -> Result<Self, DomainError> {
        for (profile, spec) in &profiles {
            validate_absolute_clean_path(&spec.executable, &format!("{profile:?} executable"))?;
            for (src, dst) in &spec.ro_binds {
                validate_absolute_clean_path(src, &format!("{profile:?} ro_bind src"))?;
                validate_absolute_clean_path(dst, &format!("{profile:?} ro_bind dst"))?;
            }
            for arg in &spec.args {
                if arg.contains('\0') {
                    return Err(DomainError::PolicyViolation(format!(
                        "{profile:?} arg must not contain NUL bytes"
                    )));
                }
            }
        }
        Ok(Self {
            profiles,
            timeout_ms: DEFAULT_SANDBOX_TIMEOUT_MS,
        })
    }

    /// Overrides the per-execution timeout in milliseconds (must be greater than zero).
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Result<Self, DomainError> {
        if timeout_ms == 0 {
            return Err(DomainError::PolicyViolation(
                "sandbox timeout_ms must be greater than zero".to_owned(),
            ));
        }
        self.timeout_ms = timeout_ms;
        Ok(self)
    }

    /// Returns the cgroup v2 systemd directives matching the profile resource limits.
    pub fn cgroup_v2_directives(profile: SandboxProfile) -> Vec<String> {
        let limits = profile.limits();
        vec![
            format!("MemoryMax={}", limits.memory_max_bytes),
            format!("TasksMax={}", limits.tasks_max),
        ]
    }

    /// Builds the hardened `bwrap` argument vector referencing an open seccomp BPF descriptor.
    pub fn build_bwrap_args(
        &self,
        profile: SandboxProfile,
        seccomp_fd: u32,
    ) -> Result<Vec<String>, DomainError> {
        let spec = self.profiles.get(&profile).ok_or_else(|| {
            DomainError::PolicyViolation(format!("sandbox profile `{profile:?}` is not configured"))
        })?;

        let mut args = Vec::new();
        for (src, dst) in &spec.ro_binds {
            let src_s = src.to_str().ok_or_else(|| {
                DomainError::PolicyViolation("ro_bind src must be valid UTF-8".to_owned())
            })?;
            let dst_s = dst.to_str().ok_or_else(|| {
                DomainError::PolicyViolation("ro_bind dst must be valid UTF-8".to_owned())
            })?;
            args.push("--ro-bind".to_owned());
            args.push(src_s.to_owned());
            args.push(dst_s.to_owned());
        }

        args.extend([
            "--proc".to_owned(),
            "/proc".to_owned(),
            "--dev".to_owned(),
            "/dev".to_owned(),
            "--unshare-all".to_owned(),
            "--unshare-net".to_owned(),
            "--die-with-parent".to_owned(),
            "--new-session".to_owned(),
            "--clearenv".to_owned(),
            "--cap-drop".to_owned(),
            "ALL".to_owned(),
            "--setenv".to_owned(),
            "PYTHONDONTWRITEBYTECODE".to_owned(),
            "1".to_owned(),
            "--setenv".to_owned(),
            "HF_HUB_OFFLINE".to_owned(),
            "1".to_owned(),
            "--seccomp".to_owned(),
            seccomp_fd.to_string(),
            "--".to_owned(),
        ]);

        let exec_s = spec.executable.to_str().ok_or_else(|| {
            DomainError::PolicyViolation("executable path must be valid UTF-8".to_owned())
        })?;
        args.push(exec_s.to_owned());
        args.extend(spec.args.iter().cloned());

        Ok(args)
    }
}

#[cfg(target_os = "linux")]
struct TempBpfGuard {
    dir: PathBuf,
    file: PathBuf,
}

#[cfg(target_os = "linux")]
impl TempBpfGuard {
    fn create(bpf_bytes: &[u8]) -> Result<Self, DomainError> {
        use std::fs::{DirBuilder, File, OpenOptions};
        use std::io::{Read, Write};
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

        let mut entropy = [0_u8; 16];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut entropy))
            .map_err(|err| {
                DomainError::PortFailure(format!("failed to read /dev/urandom for BPF dir: {err}"))
            })?;

        let dir = std::env::temp_dir().join(format!("nuka_bpf_{}", hex::encode(entropy)));
        DirBuilder::new().mode(0o700).create(&dir).map_err(|err| {
            DomainError::PortFailure(format!("failed to create secure BPF temp dir: {err}"))
        })?;

        let file = dir.join("filter.bpf");
        let create_result = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&file)
            .and_then(|mut f| {
                f.write_all(bpf_bytes)?;
                f.flush()
            });

        if let Err(err) = create_result {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(DomainError::PortFailure(format!(
                "failed to write seccomp BPF filter: {err}"
            )));
        }

        Ok(Self { dir, file })
    }
}

#[cfg(target_os = "linux")]
impl Drop for TempBpfGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(target_os = "linux")]
fn host_seccomp_arch() -> Result<SeccompArch, DomainError> {
    #[cfg(target_arch = "x86_64")]
    {
        Ok(SeccompArch::X86_64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Ok(SeccompArch::Aarch64)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Err(DomainError::PortFailure(
            "unsupported Linux architecture for seccomp BPF".to_owned(),
        ))
    }
}

impl SandboxRunner for LinuxBwrapSandboxRunner {
    fn execute_isolated(&self, profile: &str, payload: &[u8]) -> Result<Vec<u8>, DomainError> {
        let parsed = SandboxProfile::parse(profile)?;
        let limits = parsed.limits();
        let bwrap_args = self.build_bwrap_args(parsed, 3)?;

        #[cfg(target_os = "linux")]
        {
            use std::io::{ErrorKind, Read, Write};
            use std::process::{Command, Stdio};
            use std::sync::mpsc::{self, RecvTimeoutError};
            use std::thread;
            use std::time::Duration;

            let arch = host_seccomp_arch()?;
            let bpf_bytes = compile_seccomp_bpf(arch, limits.seccomp_mode);
            let bpf_guard = TempBpfGuard::create(&bpf_bytes)?;

            let mut cmd = Command::new("/bin/sh");
            cmd.env_clear()
                .arg("-c")
                .arg(r#"exec 3<"$1"; shift; exec "$@""#)
                .arg("--")
                .arg(&bpf_guard.file)
                .arg("/usr/bin/prlimit")
                .arg(format!("--core={}", limits.rlimit_core_bytes));
            if limits.rlimit_fsize_zero {
                cmd.arg("--fsize=0");
            }
            cmd.arg("--nofile=256")
                .arg("--")
                .arg("/usr/bin/bwrap")
                .args(&bwrap_args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = cmd.spawn().map_err(|err| {
                DomainError::PortFailure(format!("failed to spawn sandboxed process: {err}"))
            })?;

            let mut stdin = child.stdin.take().ok_or_else(|| {
                DomainError::PortFailure("failed to acquire sandbox stdin pipe".to_owned())
            })?;
            let stdout = child.stdout.take().ok_or_else(|| {
                DomainError::PortFailure("failed to acquire sandbox stdout pipe".to_owned())
            })?;
            let stderr = child.stderr.take().ok_or_else(|| {
                DomainError::PortFailure("failed to acquire sandbox stderr pipe".to_owned())
            })?;

            let payload_owned = payload.to_vec();
            let writer_handle = thread::spawn(move || -> Result<(), std::io::Error> {
                match stdin.write_all(&payload_owned) {
                    Ok(()) => {
                        let _ = stdin.flush();
                        Ok(())
                    }
                    Err(err) if err.kind() == ErrorKind::BrokenPipe => Ok(()),
                    Err(err) => Err(err),
                }
            });

            let stderr_handle = thread::spawn(move || -> Vec<u8> {
                let mut err_buf = Vec::new();
                let _ = stderr
                    .take((MAX_SANDBOX_STDERR_BYTES as u64).saturating_add(1))
                    .read_to_end(&mut err_buf);
                err_buf
            });

            let stdout_limit = (limits.max_stdout_bytes as u64).saturating_add(1);
            let (stdout_tx, stdout_rx) = mpsc::channel();
            let stdout_handle = thread::spawn(move || {
                let mut out_buf = Vec::new();
                let res = stdout.take(stdout_limit).read_to_end(&mut out_buf);
                let _ = stdout_tx.send(res.map(|_| out_buf));
            });

            let timeout = Duration::from_millis(self.timeout_ms);
            let read_result = match stdout_rx.recv_timeout(timeout) {
                Ok(res) => res,
                Err(RecvTimeoutError::Timeout) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = writer_handle.join();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(DomainError::PortFailure(
                        "sandbox execution timed out".to_owned(),
                    ));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = writer_handle.join();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(DomainError::PortFailure(
                        "sandbox stdout reader thread exited unexpectedly".to_owned(),
                    ));
                }
            };

            let out_buf = match read_result {
                Ok(buf) => buf,
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = writer_handle.join();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(DomainError::PortFailure(format!(
                        "failed to read sandbox stdout: {err}"
                    )));
                }
            };

            let _ = stdout_handle.join();

            if out_buf.len() > limits.max_stdout_bytes {
                let _ = child.kill();
                let _ = child.wait();
                let _ = writer_handle.join();
                let _ = stderr_handle.join();
                return Err(DomainError::PolicyViolation(format!(
                    "sandbox stdout exceeded limit of {} bytes",
                    limits.max_stdout_bytes
                )));
            }

            // Reap the child while also enforcing the timeout if it closed stdout early.
            let poll_interval = Duration::from_millis(5);
            let max_polls = self.timeout_ms.div_ceil(5).max(1);
            let mut exited_status = None;
            for _ in 0..max_polls {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        exited_status = Some(status);
                        break;
                    }
                    Ok(None) => thread::sleep(poll_interval),
                    Err(err) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = writer_handle.join();
                        let _ = stderr_handle.join();
                        return Err(DomainError::PortFailure(format!(
                            "failed to wait for sandbox process: {err}"
                        )));
                    }
                }
            }
            let status = match exited_status {
                Some(status) => status,
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = writer_handle.join();
                    let _ = stderr_handle.join();
                    return Err(DomainError::PortFailure(
                        "sandbox execution timed out".to_owned(),
                    ));
                }
            };

            let writer_res = writer_handle.join().map_err(|_| {
                DomainError::PortFailure("sandbox stdin writer thread panicked".to_owned())
            })?;
            let stderr_buf = stderr_handle.join().unwrap_or_default();

            if !status.success() {
                let diag = String::from_utf8_lossy(&stderr_buf[..stderr_buf.len().min(512)]);
                return Err(DomainError::PortFailure(format!(
                    "sandbox process exited with status {status}: {diag}"
                )));
            }
            if let Err(err) = writer_res {
                return Err(DomainError::PortFailure(format!(
                    "failed to write payload to sandbox stdin: {err}"
                )));
            }

            Ok(out_buf)
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (limits, bwrap_args, payload);
            Err(DomainError::PortFailure(
                "Linux bwrap sandbox execution requires Linux".to_owned(),
            ))
        }
    }
}
