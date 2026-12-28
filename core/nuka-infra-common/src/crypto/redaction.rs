//! Constant-time comparisons, `mlock`/`munlock`, `Redacted<T>`, and `RedactingJsonLayer`.

use std::collections::HashSet;
use std::fmt;
use std::io::Write;
use std::sync::{Arc, LazyLock, Mutex};

use bip39::Language;
use nuka_ports::Clock;
use regex::Regex;
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

use crate::crypto::CryptoError;

const MIN_BIP39_RUN: usize = 12;

static PEM_PRIVATE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    let begin = concat!("-----", "BEGIN", " [A-Z0-9 ]*", "PRIVATE", " KEY-----");
    let end = concat!("-----", "END", " [A-Z0-9 ]*", "PRIVATE", " KEY-----");
    Regex::new(&format!(r"(?s){begin}(?:.*?{end}|.*$)")).expect("valid pem private key regex")
});

static PASETO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"v4\.(?:public|local)\.[A-Za-z0-9\-_=]+(?:\.[A-Za-z0-9\-_=]+)?")
        .expect("valid paseto regex")
});

static BEARER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)bearer\s+[A-Za-z0-9\-._~+/=]+").expect("valid bearer regex"));

static TEST_TOKEN_HDR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)X-Nuka-Test-Token\s*[:=]\s*[^\s,;]+").expect("valid test token header regex")
});

static HEX_SECRET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[0-9a-fA-F]{64,}\b").expect("valid hex secret regex"));

static B64_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Za-z0-9\-_+/]{43,}={0,2}\b").expect("valid base64 secret regex")
});

static BIP39_WORDS: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| Language::English.word_list().iter().copied().collect());

/// Constant-time byte slice comparison backed by `subtle`.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Best-effort `mlock` for sensitive key slices (graceful error under bounded `RLIMIT_MEMLOCK`).
#[allow(unsafe_code)]
pub fn mlock_slice(bytes: &[u8]) -> Result<(), CryptoError> {
    if bytes.is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        // SAFETY: `bytes.as_ptr()` is valid for `bytes.len()` bytes for the duration of the call.
        let rc = unsafe { libc::mlock(bytes.as_ptr().cast::<libc::c_void>(), bytes.len()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(CryptoError::MlockError(
                std::io::Error::last_os_error().to_string(),
            ))
        }
    }
    #[cfg(not(unix))]
    {
        let _ = bytes;
        Ok(())
    }
}

/// Releases `mlock` on sensitive key slices.
#[allow(unsafe_code)]
pub fn munlock_slice(bytes: &[u8]) -> Result<(), CryptoError> {
    if bytes.is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        // SAFETY: `bytes.as_ptr()` is valid for `bytes.len()` bytes for the duration of the call.
        let rc = unsafe { libc::munlock(bytes.as_ptr().cast::<libc::c_void>(), bytes.len()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(CryptoError::MlockError(
                std::io::Error::last_os_error().to_string(),
            ))
        }
    }
    #[cfg(not(unix))]
    {
        let _ = bytes;
        Ok(())
    }
}

/// Disables core dumps for the current process (`RLIMIT_CORE = 0`).
#[allow(unsafe_code)]
pub fn disable_core_dumps() -> Result<(), CryptoError> {
    #[cfg(unix)]
    {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a valid initialized `libc::rlimit` pointer on the stack.
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
        if rc == 0 {
            Ok(())
        } else {
            Err(CryptoError::MlockError(
                std::io::Error::last_os_error().to_string(),
            ))
        }
    }
    #[cfg(not(unix))]
    {
        Ok(())
    }
}

/// Wrapper preventing accidental secret or PII emission in `Debug` or `Display` logs.
pub struct Redacted<T>(T);

impl<T> Redacted<T> {
    pub const fn new(inner: T) -> Self {
        Self(inner)
    }

    pub fn expose(&self) -> &T {
        &self.0
    }
}

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

fn is_bip39_word_token(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| !c.is_ascii_alphabetic());
    !trimmed.is_empty() && BIP39_WORDS.contains(trimmed.to_ascii_lowercase().as_str())
}

fn redact_bip39_runs(input: &str) -> String {
    let words: Vec<&str> = input
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '-' | '=' | ':'))
        .filter(|w| !w.is_empty())
        .collect();
    if words.len() < MIN_BIP39_RUN {
        return input.to_owned();
    }
    let mut keep = vec![true; words.len()];
    let mut found = false;
    let mut i = 0;
    while i < words.len() {
        if is_bip39_word_token(words[i]) {
            let start = i;
            while i < words.len() && is_bip39_word_token(words[i]) {
                i += 1;
            }
            if i - start >= MIN_BIP39_RUN {
                found = true;
                for slot in &mut keep[start..i] {
                    *slot = false;
                }
            }
        } else {
            i += 1;
        }
    }
    if !found {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    while idx < words.len() {
        if !out.is_empty() {
            out.push(' ');
        }
        if keep[idx] {
            out.push_str(words[idx]);
            idx += 1;
        } else {
            out.push_str("[REDACTED_MNEMONIC]");
            while idx < words.len() && !keep[idx] {
                idx += 1;
            }
        }
    }
    out
}

/// Redacts secrets, tokens, BIP-39 mnemonics, and deterministic PII from log strings.
pub fn redact_log_text(input: &str) -> String {
    let s = PEM_PRIVATE_KEY_RE.replace_all(input, "[REDACTED_PEM_KEY]");
    let s = PASETO_RE.replace_all(&s, "[REDACTED_TOKEN]");
    let s = BEARER_RE.replace_all(&s, "Bearer [REDACTED_TOKEN]");
    let s = TEST_TOKEN_HDR_RE.replace_all(&s, "X-Nuka-Test-Token: [REDACTED_TOKEN]");
    let s = HEX_SECRET_RE.replace_all(&s, "[REDACTED_HEX]");
    let s = redact_bip39_runs(&s);
    let s = B64_SECRET_RE.replace_all(&s, "[REDACTED_B64]");
    nuka_domain::pii::scrub_pii(&s, &[]).scrubbed
}

struct JsonFieldVisitor {
    fields: Map<String, Value>,
}

impl JsonFieldVisitor {
    fn new() -> Self {
        Self { fields: Map::new() }
    }
}

impl Visit for JsonFieldVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields.insert(
            field.name().to_owned(),
            Value::String(redact_log_text(value)),
        );
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_owned(), Value::Bool(value));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .insert(field.name().to_owned(), Value::Number(value.into()));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), Value::Number(value.into()));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let formatted = format!("{value:?}");
        self.fields.insert(
            field.name().to_owned(),
            Value::String(redact_log_text(&formatted)),
        );
    }
}

/// Tracing JSON layer that scrubs every emitted log line before writing to the sink.
#[derive(Clone)]
pub struct RedactingJsonLayer<W> {
    writer: Arc<Mutex<W>>,
    clock: Option<Arc<dyn Clock>>,
}

impl<W: Write + Send + 'static> RedactingJsonLayer<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer: Arc::new(Mutex::new(writer)),
            clock: None,
        }
    }

    /// Creates a layer stamping each JSON record using an injected deterministic `Clock`.
    pub fn with_clock(writer: W, clock: Arc<dyn Clock>) -> Self {
        Self {
            writer: Arc::new(Mutex::new(writer)),
            clock: Some(clock),
        }
    }
}

impl<S, W> Layer<S> for RedactingJsonLayer<W>
where
    S: Subscriber,
    W: Write + Send + 'static,
{
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut visitor = JsonFieldVisitor::new();
        event.record(&mut visitor);

        let meta = event.metadata();
        let mut obj = Map::new();
        if let Some(clock) = &self.clock
            && let Ok(ts) = jiff::Timestamp::from_millisecond(clock.now_unix_millis())
        {
            obj.insert("ts".to_owned(), Value::String(ts.to_string()));
        }
        obj.insert("level".to_owned(), Value::String(meta.level().to_string()));
        obj.insert("target".to_owned(), Value::String(meta.target().to_owned()));
        obj.insert("fields".to_owned(), Value::Object(visitor.fields));

        if let Ok(mut line) = serde_json::to_vec(&Value::Object(obj)) {
            line.push(b'\n');
            if let Ok(mut w) = self.writer.lock() {
                let _ = w.write_all(&line);
                let _ = w.flush();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuka_ports::FakeClock;
    use tracing_subscriber::prelude::*;

    #[derive(Clone, Default)]
    struct TestBuf(Arc<Mutex<Vec<u8>>>);

    impl Write for TestBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn redacting_json_layer_stamps_rfc3339_from_injected_clock() {
        let clock = Arc::new(FakeClock::new(1_700_000_000_000));
        let buf = TestBuf::default();
        let subscriber =
            tracing_subscriber::registry().with(RedactingJsonLayer::with_clock(buf.clone(), clock));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(flag = true, count = 7u64, delta = -3i64, "clocked event");
        });
        let raw = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(raw.contains("2023-11-14T22:13:20Z"));
        assert!(raw.contains("clocked event"));
    }

    #[test]
    fn mlock_and_munlock_handle_empty_slice() {
        assert!(mlock_slice(&[]).is_ok());
        assert!(munlock_slice(&[]).is_ok());
    }

    #[test]
    fn redacts_pem_private_key_closed_and_unclosed() {
        let begin_ec = concat!("-----", "BEGIN", " EC ", "PRIVATE", " KEY-----\n");
        let end_ec = concat!("\n-----", "END", " EC ", "PRIVATE", " KEY-----");
        let closed = format!("before {begin_ec}SYNTHETIC-NOT-A-REAL-KEY-DATA{end_ec} after");
        let out_closed = redact_log_text(&closed);
        assert!(out_closed.contains("[REDACTED_PEM_KEY]"));
        assert!(!out_closed.contains("SYNTHETIC-NOT-A-REAL-KEY-DATA"));
        assert!(out_closed.contains("before"));
        assert!(out_closed.contains("after"));

        let begin_p8 = concat!("-----", "BEGIN", " ", "PRIVATE", " KEY-----\n");
        let unclosed = format!("prefix {begin_p8}TRUNCATED-SYNTHETIC-BODY");
        let out_unclosed = redact_log_text(&unclosed);
        assert!(out_unclosed.contains("[REDACTED_PEM_KEY]"));
        assert!(!out_unclosed.contains("TRUNCATED-SYNTHETIC-BODY"));
        assert!(out_unclosed.contains("prefix"));
    }

    #[test]
    fn redacts_comma_and_hyphen_separated_bip39_mnemonics() {
        let comma = "seed=abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,about";
        let out_comma = redact_log_text(comma);
        assert!(out_comma.contains("[REDACTED_MNEMONIC]"));
        assert!(!out_comma.contains("abandon"));

        let hyphen = "abandon-abandon-abandon-abandon-abandon-abandon-abandon-abandon-abandon-abandon-abandon-about";
        let out_hyphen = redact_log_text(hyphen);
        assert!(out_hyphen.contains("[REDACTED_MNEMONIC]"));
        assert!(!out_hyphen.contains("abandon"));

        let benign = "alpha-beta, gamma; delta";
        assert_eq!(redact_log_text(benign), benign);
    }
}
