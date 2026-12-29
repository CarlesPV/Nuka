//! Gate 1 (TDD Red) tests for Nuka v5.4.0 Phase 1A Step 2A (`nuka-adapters-ai`):
//! - `LlamaRouterClient::tokenize_count` (loopback mock server)
//! - `SyncLlamaProvider` implementing `nuka_ports::LlmProvider` (`model_id`, `complete`, `erase_slot`)
//!
//! Strictly deterministic: ephemeral loopback `127.0.0.1:0` mock server,
//! zero external network calls, zero wall-clock calls, strict ASCII.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use nuka_adapters_ai::api_key::{ApiKeySecret, load_api_key_file};
use nuka_adapters_ai::llama_client::{LlamaRouterClient, LlamaRouterConfig, SyncLlamaProvider};
use nuka_ports::LlmProvider;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

static SEQ: AtomicU64 = AtomicU64::new(1);

fn test_api_key(label: &str) -> ApiKeySecret {
    let id = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "nuka_ai_step2a_{}_{}_{}",
        std::process::id(),
        id,
        label
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("llama.key");
    std::fs::write(&path, b"synthetic-step2a-test-key\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let secret = load_api_key_file(&path).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    secret
}

async fn spawn_mock_llama(
    responses: Vec<(u16, String)>,
) -> (String, tokio::sync::oneshot::Receiver<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut seen = Vec::new();
        for (status, body) in responses {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 2048];
            let mut header_end = None;
            let mut content_len = 0usize;
            loop {
                let n = stream.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none()
                    && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    for line in String::from_utf8_lossy(&req_buf[..pos]).lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && req_buf.len() >= end + content_len
                {
                    break;
                }
            }
            let first_line = String::from_utf8_lossy(&req_buf)
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned();
            seen.push(first_line);
            let reason = match status {
                200 => "OK",
                500 => "Internal Server Error",
                503 => "Service Unavailable",
                _ => "Error",
            };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
        let _ = tx.send(seen);
    });
    (format!("http://{addr}"), rx)
}

#[tokio::test]
async fn tokenize_count_returns_exact_len_and_fails_closed_on_non_200_or_bad_json() {
    let (url, rx) = spawn_mock_llama(vec![
        (200, r#"{"tokens":[1,2,3,4]}"#.to_owned()),
        (500, r#"{"error":"boom"}"#.to_owned()),
        (200, r#"{"unexpected":true}"#.to_owned()),
    ])
    .await;

    let client = LlamaRouterClient::new(LlamaRouterConfig {
        base_url: url,
        model_id: "qwen3.5-4b".to_owned(),
        api_key: test_api_key("tok"),
        timeout_ms: 5000,
    })
    .unwrap();

    assert_eq!(client.tokenize_count("hola mundo").await.unwrap(), 4);
    assert!(client.tokenize_count("fallo 500").await.is_err());
    assert!(client.tokenize_count("json invalido").await.is_err());

    let seen = rx.await.unwrap();
    assert_eq!(seen.len(), 3);
    assert!(seen[0].starts_with("POST /tokenize "));
}

#[test]
fn sync_llama_provider_implements_llm_provider_complete_and_erase_fail_closed() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let ok_chat = serde_json::json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "<think>internal</think>Respuesta limpia.",
                "reasoning_content": "must drop"
            }
        }],
        "usage": { "prompt_tokens": 5, "completion_tokens": 4 }
    })
    .to_string();

    let (url, rx) = rt.block_on(spawn_mock_llama(vec![
        (200, ok_chat),
        (200, r#"{"ok":true}"#.to_owned()),
        (503, r#"{"error":"erase failed"}"#.to_owned()),
    ]));

    let client = Arc::new(
        LlamaRouterClient::new(LlamaRouterConfig {
            base_url: url,
            model_id: "qwen3.5-4b".to_owned(),
            api_key: test_api_key("bridge"),
            timeout_ms: 5000,
        })
        .unwrap(),
    );

    let provider = SyncLlamaProvider::new(client, rt.handle().clone(), 0, 256);
    assert_eq!(provider.model_id(), "qwen3.5-4b");

    let answer = provider.complete("hola", false).unwrap();
    assert_eq!(answer, "Respuesta limpia.");
    assert!(!answer.contains("<think>"));

    assert!(provider.erase_slot(0).is_ok());
    assert!(
        provider.erase_slot(0).is_err(),
        "non-200 erase_slot must fail closed"
    );

    let seen = rt.block_on(rx).unwrap();
    assert_eq!(seen.len(), 3);
    assert!(seen[0].starts_with("POST /v1/chat/completions "));
    assert!(seen[1].starts_with("POST /slots/0?action=erase "));
    assert!(seen[2].starts_with("POST /slots/0?action=erase "));
}
