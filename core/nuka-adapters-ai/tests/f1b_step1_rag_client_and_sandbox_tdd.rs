//! Gate 1 (TDD Red) tests for F1B Step 1 (`core/nuka-adapters-ai`):
//! - `nuka_adapters_ai::rag_worker_client` (`RagWorkerUdsConfig`, `RagWorkerHealth`,
//!   `RagWorkerUdsClient`, `EmbeddingProvider`, `RerankProvider`, `health`, `unload`)
//! - `nuka_adapters_ai::sandbox` (`SandboxProfile`, `SandboxResourceLimits`, `SeccompMode`,
//!   `SeccompArch`, `compile_seccomp_bpf`, `SandboxExecutableSpec`, `LinuxBwrapSandboxRunner`,
//!   `SandboxRunner`)
//!
//! Strictly offline: uses local Unix Domain Sockets (`UnixListener`) and local `bwrap --seccomp`
//! processes on Linux. Zero external network calls, zero `aws-lc-*`, zero `ort`, zero wall clock.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use nuka_adapters_ai::rag_worker_client::{
    RagWorkerHealth, RagWorkerUdsClient, RagWorkerUdsConfig,
};
use nuka_adapters_ai::sandbox::{
    LinuxBwrapSandboxRunner, SandboxExecutableSpec, SandboxProfile, SandboxResourceLimits,
    SeccompArch, SeccompMode, compile_seccomp_bpf,
};
use nuka_ports::{EmbeddingProvider, RerankProvider, SandboxRunner};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::SeqCst);
        // Keep path short so Unix domain socket paths stay well under sun_path limits (~108 bytes).
        let path =
            std::env::temp_dir().join(format!("nk_f1b_{}_{}_{}", std::process::id(), seq, label));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_token_file(path: &Path, content: &[u8], mode: u32) {
    fs::write(path, content).expect("write token file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod token file");
    }
    let _ = mode;
}

#[cfg(unix)]
mod rag_worker_uds_tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;
    use std::thread;

    use serde_json::{Value, json};

    const SYNTHETIC_TOKEN: &str = "synthetic-f1b-uds-token-0001";

    fn spawn_single_shot_uds_server<F>(socket_path: &Path, handler: F) -> thread::JoinHandle<()>
    where
        F: FnOnce(Value) -> Vec<u8> + Send + 'static,
    {
        let listener = UnixListener::bind(socket_path).expect("bind mock UDS listener");
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept mock UDS client");
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut line = String::new();
            let _ = reader.read_line(&mut line).expect("read request");
            let req: Value = serde_json::from_str(line.trim()).expect("parse request json");
            let resp_bytes = handler(req);
            let _ = stream.write_all(&resp_bytes);
            let _ = stream.flush();
        })
    }

    fn make_valid_config(dir: &Path) -> (RagWorkerUdsConfig, PathBuf) {
        let socket_path = dir.join("rag.sock");
        let token_path = dir.join("rag.tok");
        write_token_file(
            &token_path,
            format!("{SYNTHETIC_TOKEN}\n").as_bytes(),
            0o600,
        );
        let cfg = RagWorkerUdsConfig::new(socket_path.clone(), token_path);
        (cfg, socket_path)
    }

    #[test]
    fn config_defaults_match_gate0_contract() {
        let dir = TempDir::new("cfg");
        let socket_path = dir.path().join("rag.sock");
        let token_path = dir.path().join("rag.tok");
        let cfg = RagWorkerUdsConfig::new(socket_path.clone(), token_path.clone());
        assert_eq!(cfg.socket_path, socket_path);
        assert_eq!(cfg.token_file, token_path);
        assert_eq!(cfg.timeout_ms, 5_000);
        assert_eq!(cfg.max_response_bytes, 4 * 1024 * 1024);
    }

    #[test]
    fn from_config_redacts_token_in_debug_and_enforces_0600_no_symlink_non_empty() {
        let dir = TempDir::new("tok");
        let (cfg, _sock) = make_valid_config(dir.path());
        let client = RagWorkerUdsClient::from_config(cfg).expect("valid 0600 token should load");
        let dbg = format!("{client:?}");
        assert!(
            dbg.contains("[REDACTED]"),
            "Debug output must contain [REDACTED], got: {dbg}"
        );
        assert!(
            !dbg.contains(SYNTHETIC_TOKEN),
            "Debug output must never leak session token"
        );

        // Mode 0644 must be rejected fail-closed.
        let perm_tok = dir.path().join("bad_perm.tok");
        write_token_file(&perm_tok, SYNTHETIC_TOKEN.as_bytes(), 0o644);
        assert!(
            RagWorkerUdsClient::from_config(RagWorkerUdsConfig::new(
                dir.path().join("s1.sock"),
                perm_tok,
            ))
            .is_err()
        );

        // Symlink token file must be rejected (O_NOFOLLOW).
        let target_tok = dir.path().join("target.tok");
        write_token_file(&target_tok, SYNTHETIC_TOKEN.as_bytes(), 0o600);
        let link_tok = dir.path().join("link.tok");
        symlink(&target_tok, &link_tok).expect("symlink token file");
        assert!(
            RagWorkerUdsClient::from_config(RagWorkerUdsConfig::new(
                dir.path().join("s2.sock"),
                link_tok,
            ))
            .is_err()
        );

        // Empty token file must be rejected.
        let empty_tok = dir.path().join("empty.tok");
        write_token_file(&empty_tok, b"   \n", 0o600);
        assert!(
            RagWorkerUdsClient::from_config(RagWorkerUdsConfig::new(
                dir.path().join("s3.sock"),
                empty_tok,
            ))
            .is_err()
        );

        // Symlink socket path must be rejected fail-closed.
        let real_sock = dir.path().join("real.sock");
        fs::write(&real_sock, b"").expect("create placeholder");
        let link_sock = dir.path().join("link.sock");
        symlink(&real_sock, &link_sock).expect("symlink socket path");
        let ok_tok = dir.path().join("ok.tok");
        write_token_file(&ok_tok, SYNTHETIC_TOKEN.as_bytes(), 0o600);
        assert!(
            RagWorkerUdsClient::from_config(RagWorkerUdsConfig::new(link_sock, ok_tok)).is_err()
        );
    }

    #[test]
    fn health_and_unload_round_trip() {
        let dir = TempDir::new("hlth");
        let (cfg, sock) = make_valid_config(dir.path());
        let handle = spawn_single_shot_uds_server(&sock, |req| {
            assert_eq!(req["op"], "health");
            assert_eq!(req["session_token"], SYNTHETIC_TOKEN);
            assert_eq!(req["trace_id"], "tr_f1b_01");
            serde_json::to_vec(&json!({
                "worker": "rag_ner_worker_py",
                "version": "5.4.0",
                "phase": "f1b-step1",
                "status": "ok",
                "offline_mode": true,
                "torch_loaded": false,
                "models_loaded": ["qwen3-embedding-0.6b"]
            }))
            .expect("serialize health")
        });

        let client = RagWorkerUdsClient::from_config(cfg).expect("client init");
        let health: RagWorkerHealth = client.health(Some("tr_f1b_01")).expect("health ok");
        handle.join().expect("server thread");

        assert_eq!(health.worker, "rag_ner_worker_py");
        assert_eq!(health.version, "5.4.0");
        assert_eq!(health.phase, "f1b-step1");
        assert!(health.offline_mode);
        assert!(!health.torch_loaded);
        assert_eq!(
            health.models_loaded,
            vec!["qwen3-embedding-0.6b".to_owned()]
        );

        // Unload round-trip.
        let dir2 = TempDir::new("unld");
        let (cfg2, sock2) = make_valid_config(dir2.path());
        let handle2 = spawn_single_shot_uds_server(&sock2, |req| {
            assert_eq!(req["op"], "unload");
            assert_eq!(req["session_token"], SYNTHETIC_TOKEN);
            assert_eq!(req["model"], "bge-reranker-v2-m3");
            serde_json::to_vec(&json!({
                "status": "ok",
                "unloaded": ["bge-reranker-v2-m3"]
            }))
            .expect("serialize unload")
        });

        let client2 = RagWorkerUdsClient::from_config(cfg2).expect("client2 init");
        let unloaded = client2
            .unload(Some("bge-reranker-v2-m3"))
            .expect("unload ok");
        handle2.join().expect("server2 thread");
        assert_eq!(unloaded, vec!["bge-reranker-v2-m3".to_owned()]);
    }

    #[test]
    fn embed_768_happy_path_returns_exact_finite_vector() {
        let dir = TempDir::new("emb_ok");
        let (cfg, sock) = make_valid_config(dir.path());
        let expected: Vec<f32> = (0..768).map(|i| (i as f32) / 1000.0).collect();
        let expected_clone = expected.clone();

        let handle = spawn_single_shot_uds_server(&sock, move |req| {
            assert_eq!(req["op"], "embed");
            assert_eq!(req["session_token"], SYNTHETIC_TOKEN);
            assert_eq!(req["text"], "hola nuka");
            serde_json::to_vec(&json!({
                "status": "ok",
                "embedding": expected_clone
            }))
            .expect("serialize embed response")
        });

        let client = RagWorkerUdsClient::from_config(cfg).expect("client init");
        let vec = client.embed_768("hola nuka").expect("embed should succeed");
        handle.join().expect("server thread");

        assert_eq!(vec.len(), 768);
        assert!(vec.iter().all(|v| v.is_finite()));
        assert!((vec[0] - expected[0]).abs() < 1e-6);
        assert!((vec[767] - expected[767]).abs() < 1e-6);
    }

    #[test]
    fn embed_768_rejects_empty_text_wrong_dim_non_finite_unauthorized_and_oversized() {
        // 1. Empty / whitespace-only text must fail closed without contacting any socket.
        let dir_empty = TempDir::new("emb_emp");
        let (cfg_empty, _sock_empty) = make_valid_config(dir_empty.path());
        let client_empty = RagWorkerUdsClient::from_config(cfg_empty).expect("client init");
        assert!(client_empty.embed_768("").is_err());
        assert!(client_empty.embed_768("   \t\n").is_err());

        // 2. Wrong dimension (!= 768).
        let dir_dim = TempDir::new("emb_dim");
        let (cfg_dim, sock_dim) = make_valid_config(dir_dim.path());
        let h_dim = spawn_single_shot_uds_server(&sock_dim, |_req| {
            serde_json::to_vec(&json!({
                "status": "ok",
                "embedding": vec![0.1_f32; 512]
            }))
            .expect("serialize wrong dim")
        });
        let c_dim = RagWorkerUdsClient::from_config(cfg_dim).expect("client init");
        assert!(c_dim.embed_768("dimension mismatch").is_err());
        h_dim.join().expect("server thread");

        // 3. Non-finite embedding value (NaN / Inf).
        // JSON cannot represent raw NaN/Infinity natively, so emit string/null and verify fail-closed.
        let dir_nan = TempDir::new("emb_nan");
        let (cfg_nan, sock_nan) = make_valid_config(dir_nan.path());
        let h_nan = spawn_single_shot_uds_server(&sock_nan, |_req| {
            let mut items: Vec<String> = (0..767).map(|_| "0.0".to_owned()).collect();
            items.push("1e500".to_owned());
            format!(r#"{{"status":"ok","embedding":[{}]}}"#, items.join(",")).into_bytes()
        });
        let c_nan = RagWorkerUdsClient::from_config(cfg_nan).expect("client init");
        assert!(c_nan.embed_768("overflow inf").is_err());
        h_nan.join().expect("server thread");

        let dir_nan2 = TempDir::new("emb_nan2");
        let (cfg_nan2, sock_nan2) = make_valid_config(dir_nan2.path());
        let h_nan2 = spawn_single_shot_uds_server(&sock_nan2, |_req| {
            let mut items: Vec<String> = (0..767).map(|_| "0.0".to_owned()).collect();
            items.push("NaN".to_owned());
            format!(r#"{{"status":"ok","embedding":[{}]}}"#, items.join(",")).into_bytes()
        });
        let c_nan2 = RagWorkerUdsClient::from_config(cfg_nan2).expect("client init");
        assert!(c_nan2.embed_768("raw nan").is_err());
        h_nan2.join().expect("server thread");

        // 4. Unauthorized error response.
        let dir_auth = TempDir::new("emb_unauth");
        let (cfg_auth, sock_auth) = make_valid_config(dir_auth.path());
        let h_auth = spawn_single_shot_uds_server(&sock_auth, |_req| {
            serde_json::to_vec(&json!({
                "status": "error",
                "error": "unauthorized"
            }))
            .expect("serialize error")
        });
        let c_auth = RagWorkerUdsClient::from_config(cfg_auth).expect("client init");
        assert!(c_auth.embed_768("should fail unauthorized").is_err());
        h_auth.join().expect("server thread");

        // 5. Oversized response (> max_response_bytes).
        let dir_big = TempDir::new("emb_big");
        let (mut cfg_big, sock_big) = make_valid_config(dir_big.path());
        cfg_big.max_response_bytes = 256;
        let h_big = spawn_single_shot_uds_server(&sock_big, |_req| {
            let pad = "a".repeat(512);
            format!(r#"{{"status":"ok","pad":"{pad}","embedding":[]}}"#).into_bytes()
        });
        let c_big = RagWorkerUdsClient::from_config(cfg_big).expect("client init");
        assert!(c_big.embed_768("oversized response").is_err());
        h_big.join().expect("server thread");
    }

    #[test]
    fn rerank_happy_path_empty_bypass_and_negative_cases() {
        // 1. Empty candidates returns Ok(vec![]) without any IPC call (socket does not even exist).
        let dir_emp = TempDir::new("rr_emp");
        let (cfg_emp, _sock_emp) = make_valid_config(dir_emp.path());
        let client_emp = RagWorkerUdsClient::from_config(cfg_emp).expect("client init");
        assert_eq!(
            client_emp.score("query", &[]).expect("empty ok"),
            Vec::<f32>::new()
        );

        // 2. Happy path returning exact scores in [0.0, 1.0].
        let dir_ok = TempDir::new("rr_ok");
        let (cfg_ok, sock_ok) = make_valid_config(dir_ok.path());
        let candidates = vec![
            "doc one".to_owned(),
            "doc two".to_owned(),
            "doc three".to_owned(),
        ];
        let h_ok = spawn_single_shot_uds_server(&sock_ok, |req| {
            assert_eq!(req["op"], "rerank");
            assert_eq!(req["session_token"], SYNTHETIC_TOKEN);
            assert_eq!(req["query"], "nuka rag");
            assert_eq!(req["candidates"].as_array().unwrap().len(), 3);
            serde_json::to_vec(&json!({
                "status": "ok",
                "scores": [0.0, 0.72, 1.0]
            }))
            .expect("serialize scores")
        });
        let c_ok = RagWorkerUdsClient::from_config(cfg_ok).expect("client init");
        let scores = c_ok.score("nuka rag", &candidates).expect("rerank ok");
        h_ok.join().expect("server thread");
        assert_eq!(scores.len(), 3);
        assert!((scores[0] - 0.0).abs() < 1e-6);
        assert!((scores[1] - 0.72).abs() < 1e-6);
        assert!((scores[2] - 1.0).abs() < 1e-6);

        // 3. > 16 candidates rejected fail-closed without IPC.
        let too_many: Vec<String> = (0..17).map(|i| format!("cand_{i}")).collect();
        assert!(client_emp.score("nuka rag", &too_many).is_err());

        // 4. Mismatched score count.
        let dir_cnt = TempDir::new("rr_cnt");
        let (cfg_cnt, sock_cnt) = make_valid_config(dir_cnt.path());
        let h_cnt = spawn_single_shot_uds_server(&sock_cnt, |_req| {
            serde_json::to_vec(&json!({
                "status": "ok",
                "scores": [0.5]
            }))
            .expect("serialize mismatch")
        });
        let c_cnt = RagWorkerUdsClient::from_config(cfg_cnt).expect("client init");
        assert!(c_cnt.score("q", &candidates).is_err());
        h_cnt.join().expect("server thread");

        // 5. Out-of-range score (> 1.0 or < 0.0).
        let dir_rng = TempDir::new("rr_rng");
        let (cfg_rng, sock_rng) = make_valid_config(dir_rng.path());
        let h_rng = spawn_single_shot_uds_server(&sock_rng, |_req| {
            serde_json::to_vec(&json!({
                "status": "ok",
                "scores": [0.2, 1.05]
            }))
            .expect("serialize out of range")
        });
        let c_rng = RagWorkerUdsClient::from_config(cfg_rng).expect("client init");
        assert!(c_rng.score("q", &["a".to_owned(), "b".to_owned()]).is_err());
        h_rng.join().expect("server thread");

        let dir_neg = TempDir::new("rr_neg");
        let (cfg_neg, sock_neg) = make_valid_config(dir_neg.path());
        let h_neg = spawn_single_shot_uds_server(&sock_neg, |_req| {
            serde_json::to_vec(&json!({
                "status": "ok",
                "scores": [-0.01, 0.5]
            }))
            .expect("serialize negative score")
        });
        let c_neg = RagWorkerUdsClient::from_config(cfg_neg).expect("client init");
        assert!(c_neg.score("q", &["a".to_owned(), "b".to_owned()]).is_err());
        h_neg.join().expect("server thread");

        // 6. Unauthorized error response.
        let dir_auth = TempDir::new("rr_unauth");
        let (cfg_auth, sock_auth) = make_valid_config(dir_auth.path());
        let h_auth = spawn_single_shot_uds_server(&sock_auth, |_req| {
            serde_json::to_vec(&json!({
                "status": "error",
                "error": "unauthorized"
            }))
            .expect("serialize unauth")
        });
        let c_auth = RagWorkerUdsClient::from_config(cfg_auth).expect("client init");
        assert!(c_auth.score("q", &["a".to_owned()]).is_err());
        h_auth.join().expect("server thread");
    }
}

#[test]
fn sandbox_profile_parse_and_resource_limits_contract() {
    let cases = [
        (
            "rag_ner_worker_py",
            SandboxProfile::RagNerWorker,
            false,
            SeccompMode::AllowAfUnixOnly,
        ),
        (
            "doc_ingest_worker_py",
            SandboxProfile::DocIngestWorker,
            true,
            SeccompMode::AllowAfUnixOnly,
        ),
        (
            "media_batch_worker_py",
            SandboxProfile::MediaBatchWorker,
            false,
            SeccompMode::DenyAllSockets,
        ),
        (
            "nuka_tts_worker",
            SandboxProfile::TtsWorker,
            false,
            SeccompMode::AllowAfUnixOnly,
        ),
        (
            "mcp_class_a",
            SandboxProfile::McpClassA,
            false,
            SeccompMode::DenyAllSockets,
        ),
        (
            "whisper_cpp",
            SandboxProfile::WhisperCpp,
            false,
            SeccompMode::DenyAllSockets,
        ),
    ];

    for (name, expected_profile, allows_fsize_nonzero, expected_seccomp) in cases {
        let parsed = SandboxProfile::parse(name).expect("allowlisted profile should parse");
        assert_eq!(parsed, expected_profile);
        let limits: SandboxResourceLimits = parsed.limits();
        assert!(limits.memory_max_bytes > 0);
        assert!(limits.tasks_max > 0);
        assert_eq!(limits.rlimit_core_bytes, 0);
        assert_eq!(limits.rlimit_fsize_zero, !allows_fsize_nonzero);
        assert_eq!(limits.max_stdout_bytes, 2 * 1024 * 1024);
        assert_eq!(limits.seccomp_mode, expected_seccomp);
    }

    for invalid in [
        "",
        "unknown",
        "MCP_CLASS_A",
        "../mcp_class_a",
        "rag_ner_worker_py ",
    ] {
        assert!(
            SandboxProfile::parse(invalid).is_err(),
            "profile `{invalid}` must be rejected"
        );
    }
}

fn bpf_instructions(bpf: &[u8]) -> Vec<(u16, u8, u8, u32)> {
    assert!(!bpf.is_empty(), "BPF bytecode must be non-empty");
    assert_eq!(
        bpf.len() % 8,
        0,
        "BPF bytecode must be a multiple of 8 bytes"
    );
    bpf.as_chunks::<8>()
        .0
        .iter()
        .map(|c| {
            let code = u16::from_ne_bytes([c[0], c[1]]);
            let jt = c[2];
            let jf = c[3];
            let k = u32::from_ne_bytes([c[4], c[5], c[6], c[7]]);
            (code, jt, jf, k)
        })
        .collect()
}

#[test]
fn compile_seccomp_bpf_encodes_arch_eperm_and_blocked_syscalls() {
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001;

    let x86_deny = compile_seccomp_bpf(SeccompArch::X86_64, SeccompMode::DenyAllSockets);
    let x86_unix = compile_seccomp_bpf(SeccompArch::X86_64, SeccompMode::AllowAfUnixOnly);
    let arm_deny = compile_seccomp_bpf(SeccompArch::Aarch64, SeccompMode::DenyAllSockets);
    let arm_unix = compile_seccomp_bpf(SeccompArch::Aarch64, SeccompMode::AllowAfUnixOnly);

    assert_ne!(
        x86_deny, x86_unix,
        "AllowAfUnixOnly must differ from DenyAllSockets"
    );
    assert_ne!(
        arm_deny, arm_unix,
        "AllowAfUnixOnly must differ from DenyAllSockets"
    );

    let x86_deny_insns = bpf_instructions(&x86_deny);
    let x86_deny_ks: Vec<u32> = x86_deny_insns.iter().map(|i| i.3).collect();
    assert!(
        x86_deny_ks.contains(&AUDIT_ARCH_X86_64),
        "x86_64 deny must check AUDIT_ARCH_X86_64"
    );
    assert!(
        x86_deny_ks.contains(&X32_SYSCALL_BIT),
        "x86_64 deny must block x32 ABI bit"
    );
    assert!(
        x86_deny_ks.contains(&SECCOMP_RET_ERRNO_EPERM),
        "program must return ERRNO(EPERM)"
    );
    for sysno in [41_u32, 53, 42, 101, 321, 323, 425, 426, 427] {
        assert!(
            x86_deny_ks.contains(&sysno),
            "x86_64 deny BPF must block syscall {sysno}"
        );
    }

    let x86_insns = bpf_instructions(&x86_unix);
    let x86_ks: Vec<u32> = x86_insns.iter().map(|i| i.3).collect();
    assert!(
        x86_ks.contains(&AUDIT_ARCH_X86_64),
        "x86_64 program must check AUDIT_ARCH_X86_64"
    );
    assert!(
        x86_ks.contains(&X32_SYSCALL_BIT),
        "x86_64 unix must block x32 ABI bit"
    );
    assert!(
        x86_ks.contains(&SECCOMP_RET_ERRNO_EPERM),
        "program must return ERRNO(EPERM)"
    );
    // x86_64: socket=41, connect=42, ptrace=101, bpf=321, userfaultfd=323, io_uring=425/426/427
    for sysno in [41_u32, 42, 101, 321, 323, 425, 426, 427] {
        assert!(
            x86_ks.contains(&sysno),
            "x86_64 BPF must block syscall {sysno}"
        );
    }

    let arm_deny_insns = bpf_instructions(&arm_deny);
    let arm_deny_ks: Vec<u32> = arm_deny_insns.iter().map(|i| i.3).collect();
    assert!(
        arm_deny_ks.contains(&AUDIT_ARCH_AARCH64),
        "aarch64 deny must check AUDIT_ARCH_AARCH64"
    );
    assert!(
        arm_deny_ks.contains(&SECCOMP_RET_ERRNO_EPERM),
        "program must return ERRNO(EPERM)"
    );
    for sysno in [198_u32, 199, 203, 117, 280, 282, 425, 426, 427] {
        assert!(
            arm_deny_ks.contains(&sysno),
            "aarch64 deny BPF must block syscall {sysno}"
        );
    }

    let arm_insns = bpf_instructions(&arm_unix);
    let arm_ks: Vec<u32> = arm_insns.iter().map(|i| i.3).collect();
    assert!(
        arm_ks.contains(&AUDIT_ARCH_AARCH64),
        "aarch64 program must check AUDIT_ARCH_AARCH64"
    );
    assert!(
        arm_ks.contains(&SECCOMP_RET_ERRNO_EPERM),
        "program must return ERRNO(EPERM)"
    );
    // aarch64: socket=198, connect=203, ptrace=117, bpf=280, userfaultfd=282, io_uring=425/426/427
    for sysno in [198_u32, 203, 117, 280, 282, 425, 426, 427] {
        assert!(
            arm_ks.contains(&sysno),
            "aarch64 BPF must block syscall {sysno}"
        );
    }
}

#[test]
fn runner_validates_executable_paths_bwrap_args_and_cgroup_directives() {
    // Reject relative executable path.
    let mut rel = BTreeMap::new();
    rel.insert(
        SandboxProfile::McpClassA,
        SandboxExecutableSpec {
            executable: PathBuf::from("bin/cat"),
            args: vec![],
            ro_binds: vec![],
        },
    );
    assert!(LinuxBwrapSandboxRunner::new(rel).is_err());

    // Reject traversal path.
    let mut trav = BTreeMap::new();
    trav.insert(
        SandboxProfile::McpClassA,
        SandboxExecutableSpec {
            executable: PathBuf::from("/usr/bin/../bin/cat"),
            args: vec![],
            ro_binds: vec![],
        },
    );
    assert!(LinuxBwrapSandboxRunner::new(trav).is_err());

    // Reject empty path.
    let mut emp = BTreeMap::new();
    emp.insert(
        SandboxProfile::McpClassA,
        SandboxExecutableSpec {
            executable: PathBuf::from(""),
            args: vec![],
            ro_binds: vec![],
        },
    );
    assert!(LinuxBwrapSandboxRunner::new(emp).is_err());

    // Valid configuration produces exact required bwrap hardening flags.
    let mut valid = BTreeMap::new();
    valid.insert(
        SandboxProfile::RagNerWorker,
        SandboxExecutableSpec {
            executable: PathBuf::from("/usr/bin/python3"),
            args: vec!["-m".to_owned(), "rag_ner_worker".to_owned()],
            ro_binds: vec![(PathBuf::from("/usr"), PathBuf::from("/usr"))],
        },
    );
    let runner = LinuxBwrapSandboxRunner::new(valid).expect("valid runner config");
    let args = runner
        .build_bwrap_args(SandboxProfile::RagNerWorker, 7)
        .expect("build bwrap args");

    for flag in [
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
    ] {
        assert!(
            args.iter().any(|a| a == flag),
            "missing flag {flag} in {args:?}"
        );
    }

    assert!(
        args.windows(2)
            .any(|w| w[0] == "--cap-drop" && w[1] == "ALL"),
        "missing --cap-drop ALL in {args:?}"
    );
    assert!(
        args.windows(3)
            .any(|w| w[0] == "--setenv" && w[1] == "PYTHONDONTWRITEBYTECODE" && w[2] == "1"),
        "missing --setenv PYTHONDONTWRITEBYTECODE 1 in {args:?}"
    );
    assert!(
        args.windows(3)
            .any(|w| w[0] == "--setenv" && w[1] == "HF_HUB_OFFLINE" && w[2] == "1"),
        "missing --setenv HF_HUB_OFFLINE 1 in {args:?}"
    );
    assert!(
        args.windows(2).any(|w| w[0] == "--seccomp" && w[1] == "7"),
        "missing --seccomp 7 in {args:?}"
    );

    // cgroup v2 directives match resource limits.
    let limits = SandboxProfile::RagNerWorker.limits();
    let directives = LinuxBwrapSandboxRunner::cgroup_v2_directives(SandboxProfile::RagNerWorker);
    assert!(
        directives.contains(&format!("MemoryMax={}", limits.memory_max_bytes)),
        "missing MemoryMax in {directives:?}"
    );
    assert!(
        directives.contains(&format!("TasksMax={}", limits.tasks_max)),
        "missing TasksMax in {directives:?}"
    );

    // Unknown profile rejected fail-closed via SandboxRunner trait.
    assert!(runner.execute_isolated("unknown_profile", b"hi").is_err());

    // Zero timeout rejected fail-closed.
    assert!(runner.with_timeout_ms(0).is_err());
}

#[cfg(target_os = "linux")]
mod linux_bwrap_live_tests {
    use super::*;

    fn standard_ro_binds() -> Vec<(PathBuf, PathBuf)> {
        ["/usr", "/lib", "/lib64", "/bin"]
            .into_iter()
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .map(|p| (p.clone(), p))
            .collect()
    }

    #[test]
    fn live_bwrap_echoes_stdin_under_mcp_class_a_and_caps_stdout_at_2mib() {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            SandboxProfile::McpClassA,
            SandboxExecutableSpec {
                executable: PathBuf::from("/bin/cat"),
                args: vec![],
                ro_binds: standard_ro_binds(),
            },
        );
        let runner = LinuxBwrapSandboxRunner::new(profiles).expect("create live runner");

        let payload = b"nuka-f1b-sandbox-echo-payload";
        let output = runner
            .execute_isolated("mcp_class_a", payload)
            .expect("live bwrap cat should succeed");
        assert_eq!(output, payload);

        // Oversized stdout (> 2 MiB) must be rejected fail-closed.
        let oversized = vec![b'A'; 2 * 1024 * 1024 + 1];
        assert!(
            runner.execute_isolated("mcp_class_a", &oversized).is_err(),
            "stdout exceeding 2 MiB must fail closed"
        );
    }

    #[test]
    fn live_bwrap_seccomp_blocks_af_inet_socket_and_socketpair_with_eperm() {
        let py = if Path::new("/usr/bin/python3").exists() {
            PathBuf::from("/usr/bin/python3")
        } else {
            panic!("expected /usr/bin/python3 on Linux test host");
        };

        let mut profiles = BTreeMap::new();
        profiles.insert(
            SandboxProfile::McpClassA,
            SandboxExecutableSpec {
                executable: py,
                args: vec![
                    "-c".to_owned(),
                    "import errno, socket, sys\nout = []\ntry:\n    socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n    out.append('SOCK:ALLOWED')\nexcept OSError as e:\n    out.append('SOCK:EPERM' if e.errno == errno.EPERM else f'SOCK:ERR:{e.errno}')\ntry:\n    socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)\n    out.append('PAIR:ALLOWED')\nexcept OSError as e:\n    out.append('PAIR:EPERM' if e.errno == errno.EPERM else f'PAIR:ERR:{e.errno}')\nsys.stdout.write(','.join(out))\n".to_owned(),
                ],
                ro_binds: standard_ro_binds(),
            },
        );
        let runner = LinuxBwrapSandboxRunner::new(profiles).expect("create live python runner");
        let output = runner
            .execute_isolated("mcp_class_a", b"")
            .expect("sandboxed python probe should run cleanly");
        assert_eq!(
            String::from_utf8_lossy(&output),
            "SOCK:EPERM,PAIR:EPERM",
            "socket(AF_INET) and socketpair(AF_UNIX) must both fail with EPERM inside mcp_class_a sandbox"
        );
    }

    #[test]
    fn live_bwrap_enforces_timeout_ms_on_sleeping_process() {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            SandboxProfile::McpClassA,
            SandboxExecutableSpec {
                executable: PathBuf::from("/bin/sleep"),
                args: vec!["5".to_owned()],
                ro_binds: standard_ro_binds(),
            },
        );
        let runner = LinuxBwrapSandboxRunner::new(profiles)
            .expect("create sleep runner")
            .with_timeout_ms(200)
            .expect("valid timeout_ms");
        let err = runner
            .execute_isolated("mcp_class_a", b"")
            .expect_err("sleeping sandbox process must time out");
        let msg = err.to_string();
        assert!(
            msg.contains("timed out"),
            "expected timeout error message, got: {msg}"
        );
    }
}
