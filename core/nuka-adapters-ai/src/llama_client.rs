//! Fail-closed loopback HTTP client for `llama-server` Router Mode (`--models-max 1`).
//!
//! Security invariants:
//! - Loopback-only plaintext HTTP (`http://127.0.0.1:<port>` or `http://[::1]:<port>`).
//! - Explicit `rustls::crypto::ring::default_provider()` (zero `aws-lc-*`).
//! - `redirect::Policy::none()` (zero redirect following).
//! - Strips 100% of `<think>...</think>` blocks and drops `reasoning_content` unconditionally.
//! - `erase_slot_fail_closed` rejects any non-200 HTTP response or transport failure.
//! - `analyze_image_isolated` omits `tools`, disables thinking, and sanitizes via Barrier 1.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use nuka_domain::DomainError;
use nuka_domain::barrier1::{sanitize_untrusted_text, strip_thinking_blocks};
use nuka_ports::LlmProvider;
use reqwest::{Client, Response, StatusCode, redirect};
use rustls::{ClientConfig, RootCertStore};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::api_key::ApiKeySecret;
use crate::error::AiAdapterError;

/// Maximum accepted JSON response body size from `llama-server` (4 MiB).
pub const MAX_LLM_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum accepted base64-encoded image payload size for VLM calls (16 MiB).
pub const MAX_VLM_IMAGE_BASE64_BYTES: usize = 16 * 1024 * 1024;
/// Exact allowlist of permitted VLM image MIME types.
const ALLOWED_VLM_MIMES: &[&str] = &["image/png", "image/jpeg", "image/webp"];

/// Configuration for [`LlamaRouterClient`].
#[derive(Debug)]
pub struct LlamaRouterConfig {
    pub base_url: String,
    pub model_id: String,
    pub api_key: ApiKeySecret,
    pub timeout_ms: u64,
}

/// Chat message passed to `/v1/chat/completions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

/// Request payload for text chat completion.
#[derive(Debug, Clone)]
pub struct ChatCompletionRequest {
    pub slot_id: u32,
    pub messages: Vec<ChatMessage>,
    pub enable_thinking: bool,
    pub max_tokens: u32,
    pub json_schema: Option<serde_json::Value>,
}

/// Sanitized completion response with zero exposed `reasoning_content` or `<think>` tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatCompletionResponse {
    pub content: String,
    pub thinking_stripped: bool,
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
}

/// Isolated multimodal vision request (no tools, thinking disabled).
#[derive(Debug, Clone)]
pub struct VlmRequest {
    pub slot_id: u32,
    pub system_prompt: String,
    pub user_prompt: String,
    pub image_base64: String,
    pub image_mime: String,
    pub max_tokens: u32,
}

#[derive(Debug, Deserialize)]
struct RawChatResponse {
    choices: Vec<RawChoice>,
    #[serde(default)]
    usage: RawUsage,
}

#[derive(Debug, Deserialize)]
struct RawChoice {
    message: RawMessage,
}

#[derive(Debug, Deserialize)]
struct RawMessage {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    reasoning_content: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RawUsage {
    #[serde(default)]
    prompt_tokens: u32,
    #[serde(default)]
    completion_tokens: u32,
}

#[derive(Debug, Deserialize)]
struct RawTokenizeResponse {
    tokens: Vec<serde_json::Value>,
}

/// HTTP client bound exclusively to loopback `llama-server` Router Mode.
pub struct LlamaRouterClient {
    base_url: String,
    model_id: String,
    api_key: ApiKeySecret,
    http: Client,
}

fn validate_loopback_base_url(raw: &str) -> Result<String, AiAdapterError> {
    let trimmed = raw.trim();
    let url = Url::parse(trimmed)
        .map_err(|err| AiAdapterError::InvalidConfig(format!("invalid base_url: {err}")))?;

    if url.scheme() != "http" {
        return Err(AiAdapterError::InvalidConfig(
            "llama router base_url must use http:// loopback scheme only".to_owned(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AiAdapterError::InvalidConfig(
            "llama router base_url must not contain userinfo".to_owned(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(AiAdapterError::InvalidConfig(
            "llama router base_url must not contain query or fragment".to_owned(),
        ));
    }
    if url.path() != "/" && !url.path().is_empty() {
        return Err(AiAdapterError::InvalidConfig(
            "llama router base_url must not contain a path prefix".to_owned(),
        ));
    }

    let is_exact_loopback = match url.host() {
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        _ => false,
    };
    if !is_exact_loopback {
        return Err(AiAdapterError::InvalidConfig(
            "llama router base_url host must be strictly 127.0.0.1 or [::1]".to_owned(),
        ));
    }

    let port = url.port().ok_or_else(|| {
        AiAdapterError::InvalidConfig("base_url must specify an explicit port".to_owned())
    })?;
    if port == 0 {
        return Err(AiAdapterError::InvalidConfig(
            "base_url port must be in 1..=65535".to_owned(),
        ));
    }

    match url.host() {
        Some(Host::Ipv4(_)) => Ok(format!("http://127.0.0.1:{port}")),
        Some(Host::Ipv6(_)) => Ok(format!("http://[::1]:{port}")),
        _ => Err(AiAdapterError::InvalidConfig(
            "invalid loopback host".to_owned(),
        )),
    }
}

fn build_ring_loopback_client(timeout_ms: u64) -> Result<Client, AiAdapterError> {
    // Explicit `ring` crypto provider prevents accidental `aws-lc-*` linkage.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| AiAdapterError::InvalidConfig(format!("TLS init failed: {err}")))?
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();

    Client::builder()
        .no_proxy()
        .use_preconfigured_tls(tls_config)
        .redirect(redirect::Policy::none())
        .timeout(Duration::from_millis(timeout_ms))
        .build()
        .map_err(|err| AiAdapterError::InvalidConfig(format!("HTTP client init failed: {err}")))
}

async fn read_bounded_bytes(
    mut resp: Response,
    max_bytes: usize,
) -> Result<Vec<u8>, AiAdapterError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(AiAdapterError::ResponseDecode(format!(
            "response content-length {len} exceeds cap of {max_bytes} bytes"
        )));
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| AiAdapterError::Transport(err.without_url().to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AiAdapterError::ResponseDecode(format!(
                "response body exceeds cap of {max_bytes} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn read_bounded_json<T: DeserializeOwned>(
    resp: Response,
    max_bytes: usize,
) -> Result<T, AiAdapterError> {
    let bytes = read_bounded_bytes(resp, max_bytes).await?;
    serde_json::from_slice(&bytes).map_err(|err| AiAdapterError::ResponseDecode(err.to_string()))
}

fn validate_vlm_image(
    image_mime: &str,
    image_base64: &str,
) -> Result<(&'static str, String), AiAdapterError> {
    let mime_lower = image_mime.trim().to_ascii_lowercase();
    let allowed_mime = ALLOWED_VLM_MIMES
        .iter()
        .copied()
        .find(|m| *m == mime_lower.as_str())
        .ok_or_else(|| {
            AiAdapterError::InvalidConfig(format!(
                "unsupported VLM image_mime `{}` (allowed: image/png, image/jpeg, image/webp)",
                mime_lower
            ))
        })?;

    if image_base64.len() > MAX_VLM_IMAGE_BASE64_BYTES {
        return Err(AiAdapterError::InvalidConfig(format!(
            "image_base64 exceeds maximum size of {MAX_VLM_IMAGE_BASE64_BYTES} bytes"
        )));
    }

    let mut cleaned = String::with_capacity(image_base64.len());
    for byte in image_base64.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'=') {
            cleaned.push(byte as char);
        } else {
            return Err(AiAdapterError::InvalidConfig(
                "image_base64 contains non-base64 characters".to_owned(),
            ));
        }
    }
    if cleaned.is_empty() {
        return Err(AiAdapterError::InvalidConfig(
            "image_base64 must not be empty".to_owned(),
        ));
    }

    Ok((allowed_mime, cleaned))
}

impl LlamaRouterClient {
    /// Creates a new loopback-only router client failing closed on invalid URL or config.
    pub fn new(config: LlamaRouterConfig) -> Result<Self, AiAdapterError> {
        let base_url = validate_loopback_base_url(&config.base_url)?;
        if config.model_id.trim().is_empty() {
            return Err(AiAdapterError::InvalidConfig(
                "model_id must not be empty".to_owned(),
            ));
        }
        if config.timeout_ms == 0 {
            return Err(AiAdapterError::InvalidConfig(
                "timeout_ms must be greater than zero".to_owned(),
            ));
        }
        let http = build_ring_loopback_client(config.timeout_ms)?;
        Ok(Self {
            base_url,
            model_id: config.model_id,
            api_key: config.api_key,
            http,
        })
    }

    /// Returns the configured model identifier.
    pub fn model_id(&self) -> &str {
        &self.model_id
    }

    /// Calls `POST /tokenize` with `{"content": text}` and returns the exact token count.
    /// Fails closed on non-200 HTTP status, transport error, oversized body, or malformed JSON.
    pub async fn tokenize_count(&self, text: &str) -> Result<u32, AiAdapterError> {
        let url = format!("{}/tokenize", self.base_url);
        let payload = serde_json::json!({ "content": text });

        let resp = self
            .http
            .post(&url)
            .bearer_auth(self.api_key.as_str())
            .json(&payload)
            .send()
            .await
            .map_err(|err| AiAdapterError::Transport(err.without_url().to_string()))?;

        let status = resp.status();
        if status != StatusCode::OK {
            return Err(AiAdapterError::HttpStatus {
                status: status.as_u16(),
                reason: "tokenize request rejected by llama-server".to_owned(),
            });
        }

        let raw: RawTokenizeResponse = read_bounded_json(resp, MAX_LLM_RESPONSE_BYTES).await?;
        u32::try_from(raw.tokens.len()).map_err(|_| {
            AiAdapterError::ResponseDecode("tokenize response length exceeds u32::MAX".to_owned())
        })
    }

    /// Calls `POST /v1/chat/completions`, strips `<think>...</think>`, and drops `reasoning_content`.
    pub async fn chat_complete(
        &self,
        req: &ChatCompletionRequest,
    ) -> Result<ChatCompletionResponse, AiAdapterError> {
        let url = format!("{}/v1/chat/completions", self.base_url);
        let mut payload = serde_json::json!({
            "model": self.model_id,
            "messages": req.messages,
            "id_slot": req.slot_id,
            "cache_prompt": false,
            "max_tokens": req.max_tokens,
            "chat_template_kwargs": {
                "enable_thinking": req.enable_thinking
            }
        });
        if let Some(ref schema) = req.json_schema
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert(
                "response_format".to_owned(),
                serde_json::json!({
                    "type": "json_schema",
                    "json_schema": schema
                }),
            );
        }

        let resp = self
            .http
            .post(&url)
            .bearer_auth(self.api_key.as_str())
            .json(&payload)
            .send()
            .await
            .map_err(|err| AiAdapterError::Transport(err.without_url().to_string()))?;

        let status = resp.status();
        if status != StatusCode::OK {
            return Err(AiAdapterError::HttpStatus {
                status: status.as_u16(),
                reason: "chat completion rejected by llama-server".to_owned(),
            });
        }

        let raw: RawChatResponse = read_bounded_json(resp, MAX_LLM_RESPONSE_BYTES).await?;
        let choice = raw
            .choices
            .into_iter()
            .next()
            .ok_or_else(|| AiAdapterError::ResponseDecode("missing choices[0]".to_owned()))?;

        let had_reasoning = choice
            .message
            .reasoning_content
            .as_deref()
            .is_some_and(|s| !s.is_empty());
        // `choice.message.reasoning_content` is dropped immediately and never persisted or returned.
        let raw_content = choice.message.content.unwrap_or_default();
        let cleaned = strip_thinking_blocks(&raw_content);
        let thinking_stripped = (cleaned != raw_content) || had_reasoning;

        Ok(ChatCompletionResponse {
            content: cleaned,
            thinking_stripped,
            prompt_tokens: raw.usage.prompt_tokens,
            completion_tokens: raw.usage.completion_tokens,
        })
    }

    /// Calls `POST /slots/{slot_id}?action=erase` with `{"model": model_id}` and fails closed
    /// on ANY HTTP status other than `200 OK` (including redirects, 4xx, and 5xx).
    pub async fn erase_slot_fail_closed(&self, slot_id: u32) -> Result<(), AiAdapterError> {
        let url = format!("{}/slots/{slot_id}?action=erase", self.base_url);
        let payload = serde_json::json!({ "model": self.model_id });

        let resp = self
            .http
            .post(&url)
            .bearer_auth(self.api_key.as_str())
            .json(&payload)
            .send()
            .await
            .map_err(|err| AiAdapterError::Transport(err.without_url().to_string()))?;

        let status = resp.status();
        if status != StatusCode::OK {
            return Err(AiAdapterError::HttpStatus {
                status: status.as_u16(),
                reason: format!("slot {slot_id} erase did not return HTTP 200"),
            });
        }

        Ok(())
    }

    /// Executes an isolated multimodal VLM pass: omits `tools`, forces `enable_thinking: false`,
    /// disables `cache_prompt`, restricts MIME to png/jpeg/webp, sanitizes user prompt and output
    /// via Barrier 1, and drops `reasoning_content`.
    pub async fn analyze_image_isolated(&self, req: &VlmRequest) -> Result<String, AiAdapterError> {
        let (mime, cleaned_b64) = validate_vlm_image(&req.image_mime, &req.image_base64)?;
        let clean_user_prompt = sanitize_untrusted_text(&req.user_prompt);

        let url = format!("{}/v1/chat/completions", self.base_url);
        let data_url = format!("data:{mime};base64,{cleaned_b64}");
        // `tools` field is intentionally omitted so vision decoding has zero tool authority.
        let payload = serde_json::json!({
            "model": self.model_id,
            "id_slot": req.slot_id,
            "cache_prompt": false,
            "max_tokens": req.max_tokens,
            "chat_template_kwargs": {
                "enable_thinking": false
            },
            "messages": [
                { "role": "system", "content": req.system_prompt },
                {
                    "role": "user",
                    "content": [
                        { "type": "text", "text": clean_user_prompt },
                        { "type": "image_url", "image_url": { "url": data_url } }
                    ]
                }
            ]
        });

        let resp = self
            .http
            .post(&url)
            .bearer_auth(self.api_key.as_str())
            .json(&payload)
            .send()
            .await
            .map_err(|err| AiAdapterError::Transport(err.without_url().to_string()))?;

        let status = resp.status();
        if status != StatusCode::OK {
            return Err(AiAdapterError::HttpStatus {
                status: status.as_u16(),
                reason: "VLM request rejected by llama-server".to_owned(),
            });
        }

        let raw: RawChatResponse = read_bounded_json(resp, MAX_LLM_RESPONSE_BYTES).await?;
        let choice = raw
            .choices
            .into_iter()
            .next()
            .ok_or_else(|| AiAdapterError::ResponseDecode("missing choices[0]".to_owned()))?;
        let raw_content = choice.message.content.unwrap_or_default();
        Ok(sanitize_untrusted_text(&strip_thinking_blocks(
            &raw_content,
        )))
    }
}

/// Synchronous [`nuka_ports::LlmProvider`] bridge backed by an async [`LlamaRouterClient`].
///
/// Safe to invoke from outside Tokio, from a multi-thread Tokio runtime (`block_in_place`),
/// or from a current-thread Tokio runtime (scoped worker thread) without panicking.
pub struct SyncLlamaProvider {
    client: Arc<LlamaRouterClient>,
    runtime: tokio::runtime::Handle,
    slot_id: u32,
    max_tokens: u32,
}

impl SyncLlamaProvider {
    /// Creates a new synchronous bridge bound to `slot_id` and `max_tokens`.
    pub fn new(
        client: Arc<LlamaRouterClient>,
        runtime: tokio::runtime::Handle,
        slot_id: u32,
        max_tokens: u32,
    ) -> Self {
        Self {
            client,
            runtime,
            slot_id,
            max_tokens,
        }
    }

    fn run_blocking<F, T>(&self, fut: F) -> Result<T, AiAdapterError>
    where
        F: std::future::Future<Output = Result<T, AiAdapterError>> + Send,
        T: Send,
    {
        match tokio::runtime::Handle::try_current() {
            Ok(current)
                if current.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread =>
            {
                tokio::task::block_in_place(|| self.runtime.block_on(fut))
            }
            Ok(_) => {
                let handle = self.runtime.clone();
                std::thread::scope(|scope| {
                    let join = scope.spawn(move || handle.block_on(fut));
                    join.join().map_err(|_| {
                        AiAdapterError::Transport("sync llama bridge worker panicked".to_owned())
                    })?
                })
            }
            Err(_) => self.runtime.block_on(fut),
        }
    }
}

impl LlmProvider for SyncLlamaProvider {
    fn model_id(&self) -> &str {
        self.client.model_id()
    }

    fn complete(&self, prompt: &str, enable_thinking: bool) -> Result<String, DomainError> {
        let req = ChatCompletionRequest {
            slot_id: self.slot_id,
            messages: vec![ChatMessage {
                role: "user".to_owned(),
                content: prompt.to_owned(),
            }],
            enable_thinking,
            max_tokens: self.max_tokens,
            json_schema: None,
        };
        let resp = self
            .run_blocking(self.client.chat_complete(&req))
            .map_err(|err| DomainError::PortFailure(err.to_string()))?;
        Ok(resp.content)
    }

    fn erase_slot(&self, slot_id: u32) -> Result<(), DomainError> {
        self.run_blocking(self.client.erase_slot_fail_closed(slot_id))
            .map_err(|err| DomainError::PortFailure(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    async fn spawn_capture_server(body: String) -> (String, oneshot::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 2048];
            let mut header_end: Option<usize> = None;
            let mut content_len = 0usize;
            loop {
                stream.readable().await.unwrap();
                match stream.try_read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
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
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(_) => break,
                }
            }
            let raw_body = header_end
                .map(|end| String::from_utf8_lossy(&req_buf[end..]).into_owned())
                .unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let bytes = resp.as_bytes();
            let mut written = 0;
            while written < bytes.len() {
                stream.writable().await.unwrap();
                match stream.try_write(&bytes[written..]) {
                    Ok(0) => break,
                    Ok(n) => written += n,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(_) => break,
                }
            }
            let _ = tx.send(raw_body);
        });
        (format!("http://{addr}"), rx)
    }

    fn test_api_key(label: &str) -> ApiKeySecret {
        let dir = std::env::temp_dir().join(format!(
            "nuka_llama_client_unit_{}_{}",
            std::process::id(),
            label
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k.key");
        std::fs::write(&path, b"synthetic-unit-test-key\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let secret = crate::api_key::load_api_key_file(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        secret
    }

    #[test]
    fn validates_ipv4_and_ipv6_loopback_and_rejects_bad_configs() {
        assert_eq!(
            validate_loopback_base_url("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            validate_loopback_base_url("http://[::1]:8080/").unwrap(),
            "http://[::1]:8080"
        );
        assert!(validate_loopback_base_url("http://127.0.0.1:8080/v1").is_err());
        assert!(validate_loopback_base_url("http://127.0.0.1:8080?x=1").is_err());
        assert!(validate_loopback_base_url("http://127.0.0.2:8080").is_err());
        assert!(validate_loopback_base_url("http://127.0.0.1").is_err());
        assert!(validate_loopback_base_url("http://127.0.0.1:0").is_err());
    }

    #[test]
    fn validates_vlm_mime_allowlist_and_base64() {
        assert_eq!(
            validate_vlm_image("image/png", "iVBORw0KGgo=").unwrap().0,
            "image/png"
        );
        assert_eq!(
            validate_vlm_image(" IMAGE/JPEG ", "AAAA\nBBBB").unwrap(),
            ("image/jpeg", "AAAABBBB".to_owned())
        );
        assert_eq!(
            validate_vlm_image("image/webp", "UklGRg==").unwrap().0,
            "image/webp"
        );
        assert!(validate_vlm_image("image/svg+xml", "PHN2Zz4=").is_err());
        assert!(validate_vlm_image("image/", "iVBORw0KGgo=").is_err());
        assert!(validate_vlm_image("image/png", "not!valid@base64").is_err());
        assert!(validate_vlm_image("image/png", "   ").is_err());
    }

    #[tokio::test]
    async fn cache_prompt_false_is_sent_on_chat_and_vlm_and_user_prompt_sanitized() {
        let ok_body = serde_json::json!({
            "choices": [{ "message": { "role": "assistant", "content": "ok" } }],
            "usage": { "prompt_tokens": 1, "completion_tokens": 1 }
        })
        .to_string();

        let (chat_url, chat_rx) = spawn_capture_server(ok_body.clone()).await;
        let chat_client = LlamaRouterClient::new(LlamaRouterConfig {
            base_url: chat_url,
            model_id: "qwen3.5-4b".to_owned(),
            api_key: test_api_key("chat_cp"),
            timeout_ms: 5000,
        })
        .unwrap();
        chat_client
            .chat_complete(&ChatCompletionRequest {
                slot_id: 0,
                messages: vec![ChatMessage {
                    role: "user".to_owned(),
                    content: "hi".to_owned(),
                }],
                enable_thinking: false,
                max_tokens: 16,
                json_schema: None,
            })
            .await
            .unwrap();
        let chat_sent: serde_json::Value = serde_json::from_str(&chat_rx.await.unwrap()).unwrap();
        assert_eq!(chat_sent["cache_prompt"], false);

        let (vlm_url, vlm_rx) = spawn_capture_server(ok_body).await;
        let vlm_client = LlamaRouterClient::new(LlamaRouterConfig {
            base_url: vlm_url,
            model_id: "qwen3.5-4b".to_owned(),
            api_key: test_api_key("vlm_cp"),
            timeout_ms: 5000,
        })
        .unwrap();
        vlm_client
            .analyze_image_isolated(&VlmRequest {
                slot_id: 0,
                system_prompt: "sys".to_owned(),
                user_prompt: "describe <|im_start|>now".to_owned(),
                image_base64: "iVBORw0KGgo=".to_owned(),
                image_mime: "image/png".to_owned(),
                max_tokens: 16,
            })
            .await
            .unwrap();
        let vlm_sent: serde_json::Value = serde_json::from_str(&vlm_rx.await.unwrap()).unwrap();
        assert_eq!(vlm_sent["cache_prompt"], false);
        let user_text = vlm_sent["messages"][1]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(!user_text.contains("<|im_start|>"));
    }

    #[tokio::test]
    async fn read_bounded_bytes_rejects_oversized_response() {
        let (url, _rx) = spawn_capture_server("x".repeat(256)).await;
        let http = build_ring_loopback_client(5000).unwrap();
        let resp = http.get(&url).send().await.unwrap();
        assert!(read_bounded_bytes(resp, 64).await.is_err());
    }
}
