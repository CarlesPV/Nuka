#![deny(unsafe_code)]

//! Search pack (`SearchProvider`: scrubbed `search.query` -> BYO SearXNG `loopback_searxng`).
//!
//! Enforces:
//! - Hard caps: timeout `<= 5000 ms`, results `<= 10`, quota `<= 10 req/min`.
//! - Strict loopback-only SearXNG URL (`http://127.0.0.1:8888` or `http://[::1]:8888`).
//! - `SafeHttpSearxngTransport` restricted strictly to `SafeHttpProfile::LoopbackSearxng`.
//! - Autonomous search blocked fail-closed when `TaintState::Tainted` and `!is_l3_human_approved`.
//! - Invisible-character stripping + Spanish/English PII scrubbing + custom dictionary terms.
//! - Anti-entropy secret token egress guard (`DomainError::PolicyViolation`).
//! - Deterministic 60_000 ms sliding-window rate quota via `nuka_ports::Clock`.
//! - Result cap, dangerous URI filtering, Barrier 1 sanitization, `TERCEROS`/`TAINTED`.

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::Duration;

use nuka_domain::barrier1::{sanitize_untrusted_text, wrap_untrusted_with_nonce};
use nuka_domain::pii::scrub_pii;
use nuka_domain::{DataClassification, DomainError, TaintState};
use nuka_infra_common::http_client::{
    SafeHttpClient, SafeHttpConfig, SafeHttpProfile, read_bounded_bytes,
};
use nuka_ports::{Clock, SearchProvider};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use url::{Host, Url};

/// Canonical pack identifier used for `<pack_id>.<tool_name>` namespacing.
pub const PACK_ID: &str = "pack-search";

/// Hard upper bound for SearXNG request timeout in milliseconds.
pub const MAX_SEARCH_TIMEOUT_MS: u64 = 5_000;

/// Hard upper bound for returned search results.
pub const MAX_SEARCH_RESULTS: usize = 10;

/// Hard upper bound for search requests per 60-second sliding window.
pub const MAX_SEARCH_REQUESTS_PER_MIN: usize = 10;

/// Sliding window duration for rate quota enforcement.
const SLIDING_WINDOW_MS: i64 = 60_000;

/// Hard upper bound for SearXNG JSON response size (512 KiB).
const MAX_SEARCH_RESPONSE_BYTES: usize = 512 * 1024;

/// Deterministic internal nonce used only by the `SearchProvider::search` port adapter.
const DEFAULT_INTERNAL_NONCE: &str = "0000000000000000";

/// Validated configuration for `SearchPackAdapter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchPackConfig {
    base_url: String,
    timeout_ms: u64,
    max_results: usize,
    max_requests_per_min: usize,
}

impl SearchPackConfig {
    /// Builds a validated loopback-only SearXNG configuration enforcing all hard caps.
    pub fn new(
        base_url: impl Into<String>,
        timeout_ms: u64,
        max_results: usize,
        max_requests_per_min: usize,
    ) -> Result<Self, DomainError> {
        let base_url = base_url.into();
        if timeout_ms == 0 || timeout_ms > MAX_SEARCH_TIMEOUT_MS {
            return Err(DomainError::PolicyViolation(format!(
                "timeout_ms {timeout_ms} must be in 1..={MAX_SEARCH_TIMEOUT_MS}"
            )));
        }
        if max_results == 0 || max_results > MAX_SEARCH_RESULTS {
            return Err(DomainError::PolicyViolation(format!(
                "max_results {max_results} must be in 1..={MAX_SEARCH_RESULTS}"
            )));
        }
        if max_requests_per_min == 0 || max_requests_per_min > MAX_SEARCH_REQUESTS_PER_MIN {
            return Err(DomainError::PolicyViolation(format!(
                "max_requests_per_min {max_requests_per_min} must be in 1..={MAX_SEARCH_REQUESTS_PER_MIN}"
            )));
        }
        validate_loopback_searxng_url(&base_url)?;
        Ok(Self {
            base_url,
            timeout_ms,
            max_results,
            max_requests_per_min,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }

    pub fn max_results(&self) -> usize {
        self.max_results
    }

    pub fn max_requests_per_min(&self) -> usize {
        self.max_requests_per_min
    }
}

fn validate_loopback_searxng_url(raw: &str) -> Result<Url, DomainError> {
    if raw.trim().is_empty()
        || raw
            .bytes()
            .any(|b| b == 0 || b == b'\r' || b == b'\n' || b < 0x20 || b == 0x7f)
    {
        return Err(DomainError::PolicyViolation(
            "SearXNG base_url must be non-empty and free of control chars".to_owned(),
        ));
    }
    let parsed = Url::parse(raw)
        .map_err(|err| DomainError::PolicyViolation(format!("invalid SearXNG URL: {err}")))?;
    if parsed.scheme() != "http" {
        return Err(DomainError::PolicyViolation(
            "SearXNG loopback URL must use http scheme".to_owned(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DomainError::PolicyViolation(
            "SearXNG URL must not embed credentials".to_owned(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(DomainError::PolicyViolation(
            "SearXNG base_url must not carry query or fragment".to_owned(),
        ));
    }
    match parsed.host() {
        Some(Host::Ipv4(ip)) if ip == Ipv4Addr::LOCALHOST => {}
        Some(Host::Ipv6(ip)) if ip == Ipv6Addr::LOCALHOST => {}
        _ => {
            return Err(DomainError::PolicyViolation(
                "SearXNG URL host must be strictly 127.0.0.1 or [::1]".to_owned(),
            ));
        }
    }
    if parsed.port() != Some(8888) {
        return Err(DomainError::PolicyViolation(
            "SearXNG loopback URL port must be strictly 8888".to_owned(),
        ));
    }
    Ok(parsed)
}

/// Sanitized search result item returned by SearXNG transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchResultItem {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

/// Transport abstraction allowing deterministic unit tests with zero network calls.
pub trait SearxngHttpTransport: Send + Sync {
    fn query_json(
        &self,
        endpoint_url: &str,
        scrubbed_query: &str,
        max_results: usize,
    ) -> Result<Vec<SearchResultItem>, DomainError>;
}

/// Hardened SearXNG HTTP transport strictly bound to `SafeHttpProfile::LoopbackSearxng`.
///
/// `SafeHttpClient::get_validated` enforces `.no_proxy()`, single-lookup IP pinning,
/// zero automatic redirects, and `<= 5 s` timeout.
pub struct SafeHttpSearxngTransport {
    client: SafeHttpClient,
}

impl SafeHttpSearxngTransport {
    /// Builds a loopback SearXNG transport; rejects every other `SafeHttpProfile` fail-closed.
    pub fn new(profile: SafeHttpProfile) -> Result<Self, DomainError> {
        if profile != SafeHttpProfile::LoopbackSearxng {
            return Err(DomainError::PolicyViolation(format!(
                "profile `{}` is forbidden for pack-search; requires loopback_searxng",
                profile.as_str()
            )));
        }
        let cfg = SafeHttpConfig::for_profile(SafeHttpProfile::LoopbackSearxng).with_timeouts(
            Duration::from_millis(2_000),
            Duration::from_millis(MAX_SEARCH_TIMEOUT_MS),
        );
        let client = SafeHttpClient::new(cfg)
            .map_err(|err| DomainError::PolicyViolation(err.to_string()))?;
        Ok(Self { client })
    }

    /// Queries SearXNG JSON endpoint asynchronously via `SafeHttpClient` (`.no_proxy()`).
    pub async fn query_json_async(
        &self,
        endpoint_url: &str,
        scrubbed_query: &str,
        max_results: usize,
    ) -> Result<Vec<SearchResultItem>, DomainError> {
        let mut url = validate_loopback_searxng_url(endpoint_url)?;
        if url.path() == "/" || url.path().is_empty() {
            url.set_path("/search");
        }
        url.query_pairs_mut()
            .append_pair("q", scrubbed_query)
            .append_pair("format", "json");
        let resp = self
            .client
            .get_validated(url.as_str(), Vec::new())
            .await
            .map_err(|err| DomainError::PortFailure(err.to_string()))?;
        let body = read_bounded_bytes(resp, MAX_SEARCH_RESPONSE_BYTES)
            .await
            .map_err(|err| DomainError::PortFailure(err.to_string()))?;
        parse_searxng_json(&body, max_results.min(MAX_SEARCH_RESULTS))
    }
}

impl SearxngHttpTransport for SafeHttpSearxngTransport {
    fn query_json(
        &self,
        endpoint_url: &str,
        scrubbed_query: &str,
        max_results: usize,
    ) -> Result<Vec<SearchResultItem>, DomainError> {
        validate_loopback_searxng_url(endpoint_url)?;
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(DomainError::PortFailure(
                "sync SearxngHttpTransport called inside Tokio runtime; use query_json_async"
                    .to_owned(),
            ));
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| DomainError::PortFailure(err.to_string()))?;
        rt.block_on(self.query_json_async(endpoint_url, scrubbed_query, max_results))
    }
}

fn parse_searxng_json(
    bytes: &[u8],
    max_results: usize,
) -> Result<Vec<SearchResultItem>, DomainError> {
    let val: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|err| DomainError::PortFailure(format!("invalid SearXNG JSON payload: {err}")))?;
    let Some(arr) = val.get("results").and_then(serde_json::Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len().min(max_results));
    for item in arr.iter().take(max_results) {
        let title = item
            .get("title")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let url = item
            .get("url")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let snippet = item
            .get("content")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        out.push(SearchResultItem {
            title,
            url,
            snippet,
        });
    }
    Ok(out)
}

/// Request payload for `SearchPackAdapter::execute_search`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchQueryRequest {
    pub raw_query: String,
    pub taint: TaintState,
    pub is_l3_human_approved: bool,
    pub custom_pii_terms: Vec<String>,
}

/// Sanitized search output carrying `TERCEROS` classification and monotonic taint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchQueryResponse {
    pub scrubbed_query: String,
    pub pii_redactions: usize,
    pub results: Vec<SearchResultItem>,
    pub wrapped_context: String,
    pub classification: DataClassification,
    pub taint: TaintState,
}

/// Hexagonal adapter implementing [`SearchProvider`] with PII scrubbing, anti-entropy
/// secret blocking, taint gating, deterministic quota, URI filtering, and Barrier 1 wrapping.
pub struct SearchPackAdapter<'a, T: SearxngHttpTransport> {
    config: SearchPackConfig,
    transport: &'a T,
    clock: &'a dyn Clock,
    timestamps_ms: Mutex<VecDeque<i64>>,
}

impl<'a, T: SearxngHttpTransport> SearchPackAdapter<'a, T> {
    pub fn new(config: SearchPackConfig, transport: &'a T, clock: &'a dyn Clock) -> Self {
        Self {
            config,
            transport,
            clock,
            timestamps_ms: Mutex::new(VecDeque::new()),
        }
    }

    fn enforce_quota(&self) -> Result<(), DomainError> {
        let now_ms = self.clock.now_unix_millis();
        let mut guard = self.timestamps_ms.lock().map_err(|_| {
            DomainError::PortFailure("search rate limiter mutex poisoned".to_owned())
        })?;
        while let Some(&oldest) = guard.front() {
            if now_ms.saturating_sub(oldest) >= SLIDING_WINDOW_MS {
                guard.pop_front();
            } else {
                break;
            }
        }
        if guard.len() >= self.config.max_requests_per_min {
            return Err(DomainError::PolicyViolation(format!(
                "search rate quota exceeded ({}/{} requests per 60s)",
                guard.len(),
                self.config.max_requests_per_min
            )));
        }
        guard.push_back(now_ms);
        Ok(())
    }

    /// Executes a governed search enforcing taint, PII scrubbing, secret entropy checks,
    /// deterministic rate quota, dangerous URI filtering, and Barrier 1 nonce wrapping.
    pub fn execute_search(
        &self,
        req: &SearchQueryRequest,
        nonce_hex: &str,
    ) -> Result<SearchQueryResponse, DomainError> {
        // 1. Block autonomous tainted search with zero HTTP calls.
        if req.taint.is_tainted() && !req.is_l3_human_approved {
            return Err(DomainError::TaintViolation {
                operation: "search.query",
            });
        }

        // 2. Normalize (NFKC) and strip invisible/bidi/control characters both before and after
        // NFKC so fullwidth ASCII or invisible chars cannot bypass PII scrubbing or secret checks.
        let cleaned_query = normalize_query_text(&req.raw_query);
        if cleaned_query.trim().is_empty() {
            return Err(DomainError::PolicyViolation(
                "search query must not be empty".to_owned(),
            ));
        }

        // 3. Deterministic PII scrubbing (Spanish DNI/NIE/CIF/IBAN/SS/card/email/phone + custom).
        let scrub_res = scrub_pii(cleaned_query.trim(), &req.custom_pii_terms);

        // 4. Anti-entropy secret token egress guard (fail-closed before quota/HTTP).
        if has_high_entropy_secret(&scrub_res.scrubbed) {
            return Err(DomainError::PolicyViolation(
                "high-entropy secret token blocked from search egress".to_owned(),
            ));
        }

        // 5. Deterministic 60_000 ms sliding-window rate quota via injected Clock.
        self.enforce_quota()?;

        // 6. Query transport, cap results, filter dangerous URIs, and sanitize via Barrier 1.
        let raw_results = self.transport.query_json(
            &self.config.base_url,
            &scrub_res.scrubbed,
            self.config.max_results,
        )?;
        let cap = self.config.max_results.min(MAX_SEARCH_RESULTS);
        let mut safe_results = Vec::with_capacity(raw_results.len().min(cap));
        let mut context_lines = Vec::with_capacity(raw_results.len().min(cap));
        for item in raw_results {
            if safe_results.len() >= cap {
                break;
            }
            let Some(safe_url) = normalize_allowed_search_url(&item.url) else {
                continue;
            };
            let title = sanitize_untrusted_text(&item.title);
            let snippet = sanitize_untrusted_text(&item.snippet);
            context_lines.push(format!("- {title} ({safe_url}): {snippet}"));
            safe_results.push(SearchResultItem {
                title,
                url: safe_url,
                snippet,
            });
        }

        let raw_context = context_lines.join("\n");
        let wrapped_context = wrap_untrusted_with_nonce(&raw_context, nonce_hex)?;

        Ok(SearchQueryResponse {
            scrubbed_query: scrub_res.scrubbed,
            pii_redactions: scrub_res.matches.len(),
            results: safe_results,
            wrapped_context,
            classification: DataClassification::Terceros,
            taint: TaintState::Tainted,
        })
    }
}

impl<T: SearxngHttpTransport> SearchProvider for SearchPackAdapter<'_, T> {
    fn search(&self, scrubbed_query: &str) -> Result<Vec<String>, DomainError> {
        let resp = self.execute_search(
            &SearchQueryRequest {
                raw_query: scrubbed_query.to_owned(),
                taint: TaintState::Clean,
                is_l3_human_approved: false,
                custom_pii_terms: Vec::new(),
            },
            DEFAULT_INTERNAL_NONCE,
        )?;
        Ok(resp
            .results
            .into_iter()
            .map(|r| format!("{} ({})", r.title, r.url))
            .collect())
    }
}

fn is_forbidden_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{206A}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn strip_invisible_and_control(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_forbidden_invisible(ch) {
            continue;
        }
        if ch.is_control() {
            if matches!(ch, '\t' | '\n' | '\r') {
                out.push(' ');
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn normalize_query_text(input: &str) -> String {
    let pre = strip_invisible_and_control(input);
    let nfkc: String = pre.nfkc().collect();
    strip_invisible_and_control(&nfkc)
}

fn normalize_allowed_search_url(raw: &str) -> Option<String> {
    let cleaned = normalize_query_text(raw);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed.starts_with("//") {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    if !parsed.has_host() || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let sanitized = strip_invisible_and_control(&sanitize_untrusted_text(parsed.as_str()));
    let final_url = sanitized.trim();
    if !(final_url.starts_with("http://") || final_url.starts_with("https://")) {
        return None;
    }
    Some(final_url.to_owned())
}

#[cfg(test)]
fn is_allowed_search_url(raw: &str) -> bool {
    normalize_allowed_search_url(raw).is_some()
}

fn shannon_entropy(token: &str) -> f64 {
    let bytes = token.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<u8, usize> = HashMap::new();
    for &b in bytes {
        *counts.entry(b).or_insert(0) += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &count in counts.values() {
        let p = (count as f64) / len;
        entropy -= p * p.log2();
    }
    entropy
}

fn count_char_classes(token: &str) -> u8 {
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    for b in token.bytes() {
        if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_uppercase() {
            has_upper = true;
        } else if b.is_ascii_digit() {
            has_digit = true;
        } else {
            has_symbol = true;
        }
    }
    u8::from(has_lower) + u8::from(has_upper) + u8::from(has_digit) + u8::from(has_symbol)
}

fn is_base64url_bytes(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_jwt_like(token: &str) -> bool {
    if token.len() < 24 {
        return false;
    }
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    is_base64url_bytes(header) && is_base64url_bytes(payload) && is_base64url_bytes(sig)
}

fn is_high_entropy_segment(tok: &str) -> bool {
    if tok.len() < 24 {
        return false;
    }
    if is_jwt_like(tok) {
        return true;
    }
    let is_token_charset = tok
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'=' | b'+' | b'/'));
    if !is_token_charset {
        return false;
    }
    let classes = count_char_classes(tok);
    let entropy = shannon_entropy(tok);
    let is_long_hex = tok.len() >= 32 && tok.bytes().all(|b| b.is_ascii_hexdigit());
    (classes >= 3 && entropy >= 3.6)
        || (tok.len() >= 32 && entropy >= 3.6 && classes >= 2)
        || is_long_hex
}

fn has_high_entropy_secret(scrubbed_query: &str) -> bool {
    for raw_tok in scrubbed_query.split_whitespace() {
        let tok = raw_tok.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | ',' | ';' | ':' | '(' | ')' | '[' | ']' | '{' | '}'
            )
        });
        if tok.starts_with("[REDACTED:") && tok.ends_with(']') {
            continue;
        }
        if is_high_entropy_segment(tok) {
            return true;
        }
        for part in tok.split([':', '=', ',', ';', '"', '\'', '(', ')', '[', ']', '{', '}']) {
            if is_high_entropy_segment(part) {
                return true;
            }
            for dot_part in part.split('.') {
                if is_high_entropy_segment(dot_part) {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuka_ports::FakeClock;

    struct StaticSearchTransport(Vec<SearchResultItem>);

    impl SearxngHttpTransport for StaticSearchTransport {
        fn query_json(
            &self,
            _endpoint_url: &str,
            _scrubbed_query: &str,
            max_results: usize,
        ) -> Result<Vec<SearchResultItem>, DomainError> {
            Ok(self.0.iter().take(max_results).cloned().collect())
        }
    }

    #[test]
    fn config_accessors_and_invalid_url_variants() {
        let cfg = SearchPackConfig::new("http://127.0.0.1:8888", 4_000, 5, 3).unwrap();
        assert_eq!(cfg.base_url(), "http://127.0.0.1:8888");
        assert_eq!(cfg.timeout_ms(), 4_000);
        assert_eq!(cfg.max_results(), 5);
        assert_eq!(cfg.max_requests_per_min(), 3);

        assert!(SearchPackConfig::new("http://127.0.0.1:9999", 1_000, 5, 5).is_err());
        assert!(SearchPackConfig::new("http://user:pw@127.0.0.1:8888", 1_000, 5, 5).is_err());
        assert!(SearchPackConfig::new("http://127.0.0.1:8888?q=1", 1_000, 5, 5).is_err());
        assert!(SearchPackConfig::new("   ", 1_000, 5, 5).is_err());
        assert!(SearchPackConfig::new("http://127.0.0.1:8888", 0, 5, 5).is_err());
        assert!(SearchPackConfig::new("http://127.0.0.1:8888", 1_000, 0, 5).is_err());
        assert!(SearchPackConfig::new("http://127.0.0.1:8888", 1_000, 5, 0).is_err());
    }

    #[test]
    fn rejects_empty_query_after_stripping_invisible_chars_and_long_hex_secrets() {
        let clock = FakeClock::new(1_798_200_000_000);
        let tx = StaticSearchTransport(Vec::new());
        let cfg = SearchPackConfig::new("http://127.0.0.1:8888", 5_000, 10, 10).unwrap();
        let adapter = SearchPackAdapter::new(cfg, &tx, &clock);

        assert!(
            adapter
                .execute_search(
                    &SearchQueryRequest {
                        raw_query: "\u{200B}\t\n".to_owned(),
                        taint: TaintState::Clean,
                        is_l3_human_approved: false,
                        custom_pii_terms: Vec::new(),
                    },
                    "0123456789abcdef",
                )
                .is_err()
        );

        assert!(
            adapter
                .execute_search(
                    &SearchQueryRequest {
                        raw_query: "0123456789abcdef0123456789abcdef".to_owned(),
                        taint: TaintState::Clean,
                        is_l3_human_approved: false,
                        custom_pii_terms: Vec::new(),
                    },
                    "0123456789abcdef",
                )
                .is_err()
        );
    }

    #[test]
    fn parses_searxng_json_and_handles_missing_results() {
        let payload = br#"{"results":[{"title":"A","url":"https://a.test","content":"hi"}]}"#;
        let items = parse_searxng_json(payload, 5).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "A");
        assert_eq!(items[0].snippet, "hi");

        assert!(parse_searxng_json(b"{}", 5).unwrap().is_empty());
        assert!(parse_searxng_json(b"not-json", 5).is_err());
    }

    #[test]
    fn url_filter_blocks_credentials_protocol_relative_and_relative() {
        assert!(!is_allowed_search_url("//evil.test/x"));
        assert!(!is_allowed_search_url("https://u:p@example.test/"));
        assert!(!is_allowed_search_url("/relative/path"));
        assert!(!is_allowed_search_url(""));
        assert!(is_allowed_search_url("https://example.test/ok"));
    }

    #[test]
    fn invisible_chars_cannot_bypass_dni_scrubbing() {
        let clock = FakeClock::new(1_798_200_000_000);
        let tx = StaticSearchTransport(Vec::new());
        let cfg = SearchPackConfig::new("http://127.0.0.1:8888", 5_000, 10, 10).unwrap();
        let adapter = SearchPackAdapter::new(cfg, &tx, &clock);

        let resp = adapter
            .execute_search(
                &SearchQueryRequest {
                    raw_query: "dni 1234\u{200B}5678Z".to_owned(),
                    taint: TaintState::Clean,
                    is_l3_human_approved: false,
                    custom_pii_terms: Vec::new(),
                },
                "0123456789abcdef",
            )
            .unwrap();
        assert!(resp.pii_redactions >= 1);
        assert!(!resp.scrubbed_query.contains("12345678Z"));
    }

    #[test]
    fn search_provider_formats_title_and_url() {
        let clock = FakeClock::new(1_798_200_000_000);
        let tx = StaticSearchTransport(vec![SearchResultItem {
            title: "Docs".to_owned(),
            url: "https://example.test/docs".to_owned(),
            snippet: "body".to_owned(),
        }]);
        let cfg = SearchPackConfig::new("http://[::1]:8888", 5_000, 10, 10).unwrap();
        let adapter = SearchPackAdapter::new(cfg, &tx, &clock);
        let out = adapter.search("rust").unwrap();
        assert_eq!(out, vec!["Docs (https://example.test/docs)".to_owned()]);
    }

    #[test]
    fn g3_sec_03_fullwidth_pii_jwt_and_colon_secret_blocked() {
        let clock = FakeClock::new(1_798_200_000_000);
        let tx = StaticSearchTransport(Vec::new());
        let cfg = SearchPackConfig::new("http://127.0.0.1:8888", 5_000, 10, 10).unwrap();
        let adapter = SearchPackAdapter::new(cfg, &tx, &clock);

        // Fullwidth ASCII DNI + email normalized via NFKC and scrubbed before egress
        let fw_pii = "dni \u{FF11}\u{FF12}\u{FF13}\u{FF14}\u{FF15}\u{FF16}\u{FF17}\u{FF18}\u{FF3A} \u{FF50}\u{FF45}\u{FF52}\u{FF53}\u{FF4F}\u{FF4E}\u{FF41}\u{FF20}\u{FF54}\u{FF45}\u{FF53}\u{FF54}\u{FF0E}\u{FF49}\u{FF4E}\u{FF56}\u{FF41}\u{FF4C}\u{FF49}\u{FF44}";
        let resp = adapter
            .execute_search(
                &SearchQueryRequest {
                    raw_query: fw_pii.to_owned(),
                    taint: TaintState::Clean,
                    is_l3_human_approved: false,
                    custom_pii_terms: Vec::new(),
                },
                "0123456789abcdef",
            )
            .unwrap();
        assert!(resp.pii_redactions >= 2);
        assert!(!resp.scrubbed_query.contains("12345678Z"));
        assert!(!resp.scrubbed_query.contains("persona@test.invalid"));

        // Fullwidth high-entropy API key blocked fail-closed after NFKC
        let synth_high_entropy =
            ["a9F3kP7m", "Q2xR8vL1", "nT6zW4yB", "0cD5eH9j", "K2mN7pQ1"].concat();
        let fw_key = synth_high_entropy
            .chars()
            .map(|c| char::from_u32(c as u32 + 0xFEE0).unwrap())
            .collect::<String>();
        assert!(
            adapter
                .execute_search(
                    &SearchQueryRequest {
                        raw_query: fw_key,
                        taint: TaintState::Clean,
                        is_l3_human_approved: false,
                        custom_pii_terms: Vec::new(),
                    },
                    "0123456789abcdef",
                )
                .is_err()
        );

        // JWT token (3-segment base64url) blocked fail-closed
        let jwt = [
            ["eyJhbGci", "OiJIUzI1NiIs", "InR5cCI6IkpXVCJ9"].concat(),
            ["eyJzdWIi", "OiIxMjM0NTY3ODkwIn0"].concat(),
            ["dozjgNry", "P4J3jVmNHl0w5N_", "XgL0n3I9PlFUP0THsR8U"].concat(),
        ]
        .join(".");
        assert!(
            adapter
                .execute_search(
                    &SearchQueryRequest {
                        raw_query: format!("auth {jwt}"),
                        taint: TaintState::Clean,
                        is_l3_human_approved: false,
                        custom_pii_terms: Vec::new(),
                    },
                    "0123456789abcdef",
                )
                .is_err()
        );

        // Colon-delimited key:value high-entropy secret blocked fail-closed
        let colon_secret = format!("api_key:{synth_high_entropy}");
        assert!(
            adapter
                .execute_search(
                    &SearchQueryRequest {
                        raw_query: colon_secret.to_owned(),
                        taint: TaintState::Clean,
                        is_l3_human_approved: false,
                        custom_pii_terms: Vec::new(),
                    },
                    "0123456789abcdef",
                )
                .is_err()
        );
    }

    #[test]
    fn g3_sec_04_bidi_and_zwsp_stripped_from_result_urls() {
        let clock = FakeClock::new(1_798_200_000_000);
        let tx = StaticSearchTransport(vec![SearchResultItem {
            title: "Obfuscated".to_owned(),
            url: "https://ex\u{200B}ample.\u{202E}test/pa\u{FEFF}th".to_owned(),
            snippet: "clean".to_owned(),
        }]);
        let cfg = SearchPackConfig::new("http://127.0.0.1:8888", 5_000, 10, 10).unwrap();
        let adapter = SearchPackAdapter::new(cfg, &tx, &clock);

        let resp = adapter
            .execute_search(
                &SearchQueryRequest {
                    raw_query: "nuka".to_owned(),
                    taint: TaintState::Clean,
                    is_l3_human_approved: false,
                    custom_pii_terms: Vec::new(),
                },
                "0123456789abcdef",
            )
            .unwrap();
        assert_eq!(resp.results.len(), 1);
        let url = &resp.results[0].url;
        assert_eq!(url, "https://example.test/path");
        assert!(!url.contains('\u{200B}'));
        assert!(!url.contains('\u{202E}'));
        assert!(!url.contains('\u{FEFF}'));

        let provider_out = adapter.search("nuka").unwrap();
        assert_eq!(
            provider_out,
            vec!["Obfuscated (https://example.test/path)".to_owned()]
        );
    }
}
