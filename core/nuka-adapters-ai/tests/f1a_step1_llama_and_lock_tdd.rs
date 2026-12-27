//! Gate 1 (TDD Red) tests for Phase 1A Step 1:
//! - `nuka_adapters_ai::error`
//! - `nuka_adapters_ai::api_key`
//! - `nuka_adapters_ai::models_lock`
//! - `nuka_adapters_ai::preset_config`
//! - `nuka_adapters_ai::llama_client`
//!
//! Strictly offline: uses in-process loopback `tokio::net::TcpListener` (`127.0.0.1:0`),
//! zero external network calls, zero secrets committed.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use nuka_adapters_ai::api_key::load_api_key_file;
use nuka_adapters_ai::llama_client::{
    ChatCompletionRequest, ChatMessage, LlamaRouterClient, LlamaRouterConfig, VlmRequest,
};
use nuka_adapters_ai::models_lock::ModelsLockVerifier;
use nuka_adapters_ai::preset_config::LlamaPresetFile;
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "nuka_f1a_step1_tdd_{}_{}_{}",
        std::process::id(),
        seq,
        label
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn write_mode_0600(path: &Path, content: &[u8]) {
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[derive(Debug)]
struct CapturedHttpRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl CapturedHttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == lower)
            .map(|(_, v)| v.as_str())
    }
}

async fn read_http_request(stream: &mut TcpStream) -> CapturedHttpRequest {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let mut header_end: Option<usize> = None;
    let mut content_length: usize = 0;

    loop {
        stream.readable().await.unwrap();
        match stream.try_read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let hdr_text = String::from_utf8_lossy(&buf[..pos]);
                    for line in hdr_text.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && buf.len() >= end + content_length
                {
                    break;
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => panic!("mock tcp read failed: {e}"),
        }
    }

    let end = header_end.unwrap_or(buf.len());
    let hdr_text = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut lines = hdr_text.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let target = parts.next().unwrap_or("").to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    let body = String::from_utf8_lossy(&buf[end..]).into_owned();
    CapturedHttpRequest {
        method,
        target,
        headers,
        body,
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &str,
    body: &str,
) {
    let raw = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n{body}",
        body.len()
    );
    let bytes = raw.as_bytes();
    let mut written = 0;
    while written < bytes.len() {
        stream.writable().await.unwrap();
        match stream.try_write(&bytes[written..]) {
            Ok(0) => break,
            Ok(n) => written += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => panic!("mock tcp write failed: {e}"),
        }
    }
}

async fn spawn_once_server(
    status: u16,
    reason: &'static str,
    extra_headers: &'static str,
    response_body: String,
) -> (String, oneshot::Receiver<CapturedHttpRequest>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let captured = read_http_request(&mut stream).await;
        write_http_response(&mut stream, status, reason, extra_headers, &response_body).await;
        let _ = tx.send(captured);
    });
    (format!("http://{addr}"), rx)
}

// ---------------------------------------------------------------------------
// api_key tests
// ---------------------------------------------------------------------------

#[test]
fn api_key_loader_accepts_0600_and_redacts_debug() {
    let dir = temp_dir("api_key_ok");
    let key_path = dir.join("llama.key");
    let raw_secret = ["fixture", "alpha", "token"].join("_");
    write_mode_0600(&key_path, format!("{raw_secret}\n").as_bytes());

    let loaded = load_api_key_file(&key_path).unwrap();
    assert_eq!(loaded.as_str(), raw_secret);
    let debug_repr = format!("{loaded:?}");
    assert!(!debug_repr.contains(&raw_secret));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn api_key_loader_rejects_empty_and_oversized_files() {
    let dir = temp_dir("api_key_bounds");
    let empty_path = dir.join("empty.key");
    write_mode_0600(&empty_path, b"   \n");
    assert!(load_api_key_file(&empty_path).is_err());

    let big_path = dir.join("oversized.key");
    write_mode_0600(&big_path, &vec![b'A'; 65 * 1024]);
    assert!(load_api_key_file(&big_path).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn api_key_loader_rejects_permissive_mode_and_symlink() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = temp_dir("api_key_unix");
    let key_path = dir.join("loose.key");
    fs::write(&key_path, b"synthetic-loose-key-value\n").unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_api_key_file(&key_path).is_err());

    let real_path = dir.join("real.key");
    write_mode_0600(&real_path, b"synthetic-real-key-value\n");
    let link_path = dir.join("link.key");
    symlink(&real_path, &link_path).unwrap();
    assert!(load_api_key_file(&link_path).is_err());

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// models_lock tests
// ---------------------------------------------------------------------------

#[test]
fn models_lock_verifies_prompt_and_rejects_tamper_pending_banned_and_bad_magic() {
    let dir = temp_dir("models_lock");
    fs::create_dir_all(dir.join("prompts")).unwrap();
    fs::create_dir_all(dir.join("models")).unwrap();

    let prompt_bytes = b"System prompt v1 synthetic fixture.\n";
    fs::write(dir.join("prompts/ok.txt"), prompt_bytes).unwrap();
    let ok_hash = sha256_hex(prompt_bytes);

    let tampered_bytes = b"System prompt tampered fixture.\n";
    fs::write(
        dir.join("prompts/tampered.txt"),
        b"System prompt Xampered fixture.\n",
    )
    .unwrap();
    let tampered_hash = sha256_hex(tampered_bytes);

    let banned_pkl = b"not-allowed-pickle";
    fs::write(dir.join("models/bad.pkl"), banned_pkl).unwrap();
    let banned_pkl_hash = sha256_hex(banned_pkl);

    let banned_pt = b"not-allowed-torch";
    fs::write(dir.join("models/bad.pt"), banned_pt).unwrap();
    let banned_pt_hash = sha256_hex(banned_pt);

    let fake_gguf = b"NOTG0123456789";
    fs::write(dir.join("models/fake.gguf"), fake_gguf).unwrap();
    let fake_gguf_hash = sha256_hex(fake_gguf);

    let hdf5_onnx = b"\x89HDF\r\n\x1a\nfake-onnx";
    fs::write(dir.join("models/hdf5.onnx"), hdf5_onnx).unwrap();
    let hdf5_onnx_hash = sha256_hex(hdf5_onnx);

    let pickle_onnx = b"\x80\x04fake-onnx";
    fs::write(dir.join("models/pickle.onnx"), pickle_onnx).unwrap();
    let pickle_onnx_hash = sha256_hex(pickle_onnx);

    let lock = serde_json::json!({
        "schema_version": "5.4.0",
        "artifacts": [
            { "id": "prompt-ok", "path": "prompts/ok.txt", "sha256": ok_hash, "format": "prompt", "status": "pinned" },
            { "id": "prompt-tampered", "path": "prompts/tampered.txt", "sha256": tampered_hash, "format": "prompt", "status": "pinned" },
            { "id": "prompt-pending", "path": "prompts/ok.txt", "sha256": "0000000000000000000000000000000000000000000000000000000000000000", "format": "prompt", "status": "pending_download" },
            { "id": "bad-pkl", "path": "models/bad.pkl", "sha256": banned_pkl_hash, "format": "pkl", "status": "pinned" },
            { "id": "bad-pt", "path": "models/bad.pt", "sha256": banned_pt_hash, "format": "pt", "status": "pinned" },
            { "id": "fake-gguf", "path": "models/fake.gguf", "sha256": fake_gguf_hash, "format": "gguf", "status": "pinned" },
            { "id": "hdf5-onnx", "path": "models/hdf5.onnx", "sha256": hdf5_onnx_hash, "format": "onnx", "status": "pinned" },
            { "id": "pickle-onnx", "path": "models/pickle.onnx", "sha256": pickle_onnx_hash, "format": "onnx", "status": "pinned" }
        ]
    });
    let lock_path = dir.join("models.lock.json");
    fs::write(&lock_path, serde_json::to_vec_pretty(&lock).unwrap()).unwrap();

    let verifier = ModelsLockVerifier::from_file(&lock_path).unwrap();
    assert!(verifier.verify_artifact("prompt-ok", &dir).is_ok());
    assert_eq!(
        verifier.load_verified_prompt("prompt-ok", &dir).unwrap(),
        std::str::from_utf8(prompt_bytes).unwrap()
    );
    assert!(verifier.verify_artifact("prompt-tampered", &dir).is_err());
    assert!(verifier.verify_artifact("prompt-pending", &dir).is_err());
    assert!(verifier.verify_artifact("bad-pkl", &dir).is_err());
    assert!(verifier.verify_artifact("bad-pt", &dir).is_err());
    assert!(verifier.verify_artifact("fake-gguf", &dir).is_err());
    assert!(verifier.verify_artifact("hdf5-onnx", &dir).is_err());
    assert!(verifier.verify_artifact("pickle-onnx", &dir).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn models_lock_verifies_all_five_repo_prompts() {
    let root = repo_root();
    let lock_path = root.join("models.lock.json");
    let raw: serde_json::Value = serde_json::from_slice(&fs::read(&lock_path).unwrap()).unwrap();
    let prompt_ids: Vec<String> = raw["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| {
            let path = entry["path"].as_str().unwrap_or("");
            path.starts_with("prompts/") && path.ends_with(".txt")
        })
        .map(|entry| entry["id"].as_str().unwrap().to_owned())
        .collect();

    assert_eq!(
        prompt_ids.len(),
        5,
        "expected exactly 5 prompts/*.txt entries in models.lock.json"
    );

    let verifier = ModelsLockVerifier::from_file(&lock_path).unwrap();
    for id in prompt_ids {
        verifier.verify_artifact(&id, &root).unwrap();
        let content = verifier.load_verified_prompt(&id, &root).unwrap();
        assert!(!content.trim().is_empty(), "prompt {id} must not be empty");
    }
}

// ---------------------------------------------------------------------------
// preset_config tests
// ---------------------------------------------------------------------------

#[test]
fn repo_llama_presets_ini_validates_qwen35_4b_invariants() {
    let path = repo_root().join("config/llama_presets.ini");
    let parsed = LlamaPresetFile::from_file(&path).unwrap();
    parsed.validate_dev_service_invariants().unwrap();

    let qwen = parsed.get("qwen3.5-4b").expect("missing [qwen3.5-4b]");
    assert_eq!(qwen.ctx_size, 8192);
    assert_eq!(qwen.cache_ram, 0);
    assert!(qwen.slots);
    assert!(qwen.jinja);
    assert_eq!(qwen.reasoning_budget, 1024);
    assert_eq!(qwen.parallel, 1);
    assert!(!qwen.chat_template_file.is_empty());
}

#[test]
fn llama_presets_rejects_violated_invariants() {
    let dir = temp_dir("presets_invalid");
    let valid_base = "\
[qwen3.5-4b]
model = models/Qwen3.5-4B-Q4_K_M.gguf
ctx-size = 8192
parallel = 1
cache-ram = 0
slots = true
jinja = true
chat-template-file = models/templates/qwen35_audited.jinja
reasoning-budget = 1024
";

    let bad_cases = [
        (
            "cache_ram",
            valid_base.replace("cache-ram = 0", "cache-ram = 1024"),
        ),
        (
            "slots_false",
            valid_base.replace("slots = true", "slots = false"),
        ),
        (
            "jinja_false",
            valid_base.replace("jinja = true", "jinja = false"),
        ),
        (
            "reasoning_budget",
            valid_base.replace("reasoning-budget = 1024", "reasoning-budget = 2048"),
        ),
        (
            "embedded_api_key",
            format!("{valid_base}api-key = secret\n"),
        ),
        (
            "ctx_size_invalid",
            valid_base.replace("ctx-size = 8192", "ctx-size = 16384"),
        ),
    ];

    for (name, ini) in bad_cases {
        let p = dir.join(format!("{name}.ini"));
        fs::write(&p, ini).unwrap();
        let res =
            LlamaPresetFile::from_file(&p).and_then(|cfg| cfg.validate_dev_service_invariants());
        assert!(res.is_err(), "expected preset case {name} to fail closed");
    }

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// llama_client tests (loopback mock only, 0 external network)
// ---------------------------------------------------------------------------

#[test]
fn llama_client_rejects_non_loopback_https_and_userinfo_urls() {
    let dir = temp_dir("client_urls");
    let key_path = dir.join("llama.key");
    write_mode_0600(&key_path, b"synthetic-loopback-key-123456\n");

    let bad_urls = [
        "http://169.254.169.254:8080",
        "http://example.com:8080",
        "http://192.0.2.10:8080",
        "https://127.0.0.1:8080",
        "http://user:pass@127.0.0.1:8080",
    ];

    for url in bad_urls {
        let key = load_api_key_file(&key_path).unwrap();
        let cfg = LlamaRouterConfig {
            base_url: url.to_owned(),
            model_id: "qwen3.5-4b".to_owned(),
            api_key: key,
            timeout_ms: 2000,
        };
        assert!(
            LlamaRouterClient::new(cfg).is_err(),
            "expected URL {url} to be rejected fail-closed"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn chat_complete_sends_bearer_slot_thinking_flag_and_strips_think_and_reasoning() {
    let dir = temp_dir("client_chat");
    let key_path = dir.join("llama.key");
    let secret = "synthetic-chat-key-abcdef012345";
    write_mode_0600(&key_path, format!("{secret}\n").as_bytes());

    let mock_body = serde_json::json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "reasoning_content": "LEAKED_REASONING_CONTENT",
                "content": "<think>outer<think>inner</think></think>Respuesta final<think>unclosed leak"
            }
        }],
        "usage": {
            "prompt_tokens": 42,
            "completion_tokens": 17
        }
    })
    .to_string();

    let (base_url, rx) = spawn_once_server(200, "OK", "", mock_body).await;
    let client = LlamaRouterClient::new(LlamaRouterConfig {
        base_url,
        model_id: "qwen3.5-4b".to_owned(),
        api_key: load_api_key_file(&key_path).unwrap(),
        timeout_ms: 5000,
    })
    .unwrap();

    let resp = client
        .chat_complete(&ChatCompletionRequest {
            slot_id: 0,
            messages: vec![ChatMessage {
                role: "user".to_owned(),
                content: "Hola".to_owned(),
            }],
            enable_thinking: false,
            max_tokens: 256,
            json_schema: None,
        })
        .await
        .unwrap();

    let captured = rx.await.unwrap();
    assert_eq!(captured.method, "POST");
    assert_eq!(
        captured.header("authorization"),
        Some(format!("Bearer {secret}").as_str())
    );
    let sent: serde_json::Value = serde_json::from_str(&captured.body).unwrap();
    assert_eq!(sent["id_slot"], 0);
    assert_eq!(sent["chat_template_kwargs"]["enable_thinking"], false);

    assert_eq!(resp.content.trim(), "Respuesta final");
    assert!(!resp.content.contains("<think"));
    assert!(!resp.content.contains("LEAKED_REASONING_CONTENT"));
    assert!(resp.thinking_stripped);
    assert_eq!(resp.prompt_tokens, 42);
    assert_eq!(resp.completion_tokens, 17);

    // Also verify enable_thinking: true propagates properly
    let (base_url2, rx2) = spawn_once_server(
        200,
        "OK",
        "",
        serde_json::json!({
            "choices": [{ "message": { "role": "assistant", "content": "ok" } }],
            "usage": { "prompt_tokens": 5, "completion_tokens": 1 }
        })
        .to_string(),
    )
    .await;
    let client2 = LlamaRouterClient::new(LlamaRouterConfig {
        base_url: base_url2,
        model_id: "qwen3.5-4b".to_owned(),
        api_key: load_api_key_file(&key_path).unwrap(),
        timeout_ms: 5000,
    })
    .unwrap();
    let _ = client2
        .chat_complete(&ChatCompletionRequest {
            slot_id: 0,
            messages: vec![ChatMessage {
                role: "user".to_owned(),
                content: "Piensa".to_owned(),
            }],
            enable_thinking: true,
            max_tokens: 128,
            json_schema: None,
        })
        .await
        .unwrap();
    let sent2: serde_json::Value = serde_json::from_str(&rx2.await.unwrap().body).unwrap();
    assert_eq!(sent2["chat_template_kwargs"]["enable_thinking"], true);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn erase_slot_fail_closed_posts_exact_route_and_rejects_500_404_and_302() {
    let dir = temp_dir("client_erase");
    let key_path = dir.join("llama.key");
    let secret = ["fixture", "erase", "token"].join("_");
    write_mode_0600(&key_path, format!("{secret}\n").as_bytes());

    let (ok_url, ok_rx) = spawn_once_server(200, "OK", "", "{}".to_owned()).await;
    let ok_client = LlamaRouterClient::new(LlamaRouterConfig {
        base_url: ok_url,
        model_id: "qwen3.5-4b".to_owned(),
        api_key: load_api_key_file(&key_path).unwrap(),
        timeout_ms: 5000,
    })
    .unwrap();
    ok_client.erase_slot_fail_closed(0).await.unwrap();

    let captured = ok_rx.await.unwrap();
    assert_eq!(captured.method, "POST");
    assert_eq!(captured.target, "/slots/0?action=erase");
    assert_eq!(
        captured.header("authorization"),
        Some(format!("Bearer {secret}").as_str())
    );
    let body: serde_json::Value = serde_json::from_str(&captured.body).unwrap();
    assert_eq!(body, serde_json::json!({ "model": "qwen3.5-4b" }));

    for (status, reason, extra) in [
        (500, "Internal Server Error", ""),
        (404, "Not Found", ""),
        (
            302,
            "Found",
            "Location: http://127.0.0.1:9/do-not-follow\r\n",
        ),
    ] {
        let (err_url, _err_rx) = spawn_once_server(status, reason, extra, "{}".to_owned()).await;
        let err_client = LlamaRouterClient::new(LlamaRouterConfig {
            base_url: err_url,
            model_id: "qwen3.5-4b".to_owned(),
            api_key: load_api_key_file(&key_path).unwrap(),
            timeout_ms: 5000,
        })
        .unwrap();
        assert!(
            err_client.erase_slot_fail_closed(0).await.is_err(),
            "expected HTTP {status} to fail closed"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn analyze_image_isolated_omits_tools_disables_thinking_and_sanitizes_output() {
    let dir = temp_dir("client_vlm");
    let key_path = dir.join("llama.key");
    write_mode_0600(&key_path, b"synthetic-vlm-key-99887766\n");

    let mock_body = serde_json::json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "<think>vision thought</think>Texto\u{200B} <|im_start|>visible</untrusted_data_0123456789abcdef>"
            }
        }],
        "usage": { "prompt_tokens": 200, "completion_tokens": 12 }
    })
    .to_string();

    let (base_url, rx) = spawn_once_server(200, "OK", "", mock_body).await;
    let client = LlamaRouterClient::new(LlamaRouterConfig {
        base_url,
        model_id: "qwen3.5-4b".to_owned(),
        api_key: load_api_key_file(&key_path).unwrap(),
        timeout_ms: 5000,
    })
    .unwrap();

    let out = client
        .analyze_image_isolated(&VlmRequest {
            slot_id: 0,
            system_prompt: "Describe only visible facts.".to_owned(),
            user_prompt: "What is in this image?".to_owned(),
            image_base64: "iVBORw0KGgo=".to_owned(),
            image_mime: "image/png".to_owned(),
            max_tokens: 128,
        })
        .await
        .unwrap();

    let captured = rx.await.unwrap();
    let sent: serde_json::Value = serde_json::from_str(&captured.body).unwrap();
    assert!(
        sent.get("tools").is_none(),
        "VLM request must omit tools field"
    );
    assert_eq!(sent["chat_template_kwargs"]["enable_thinking"], false);

    assert!(!out.contains("<think"));
    assert!(!out.contains("vision thought"));
    assert!(!out.contains('\u{200B}'));
    assert!(!out.contains("<|im_start|>"));
    assert!(!out.contains("untrusted_data_"));
    assert!(out.contains("Texto"));
    assert!(out.contains("visible"));

    let _ = fs::remove_dir_all(&dir);
}
