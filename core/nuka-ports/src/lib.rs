#![forbid(unsafe_code)]

//! Hexagonal port definitions for Nuka v5.4.0.
//! Defines all 24 exact port traits plus deterministic `FakeClock` and `fakes` module.

pub mod fakes;

use std::sync::atomic::{AtomicI64, Ordering};

use nuka_domain::{DomainError, LanguageCode, ScopedUserCtx};

/// 1. Local or BYO LLM chat/reasoning/structured JSON provider.
pub trait LlmProvider: Send + Sync {
    fn model_id(&self) -> &str;
    fn complete(&self, prompt: &str, enable_thinking: bool) -> Result<String, DomainError>;

    /// Fail-closed KV/recurrent slot erase on session, tenant, taint, or fork boundaries.
    fn erase_slot(&self, slot_id: u32) -> Result<(), DomainError>;
}

/// 2. Isolated VLM provider (`tools = []`, `RAG = 0`).
pub trait VisionProvider: Send + Sync {
    fn analyze_image(&self, image_bytes: &[u8], prompt: &str) -> Result<String, DomainError>;
}

/// 3. Speech-to-Text provider parameterized by ISO 639-1 `LanguageCode`.
pub trait SttProvider: Send + Sync {
    fn transcribe(&self, pcm_16k_mono: &[i16], lang: LanguageCode) -> Result<String, DomainError>;
}

/// 4. Text-to-Speech provider parameterized by ISO 639-1 `LanguageCode`.
pub trait TtsProvider: Send + Sync {
    fn synthesize(&self, text: &str, lang: LanguageCode) -> Result<Vec<f32>, DomainError>;
}

/// 5. Streaming PCM audio decoder (`symphonia =0.6.1` + `rubato`).
pub trait AudioDecoder: Send + Sync {
    fn decode_to_pcm_16k(&self, input_bytes: &[u8]) -> Result<Vec<i16>, DomainError>;
}

/// 6. Embedding provider (`Qwen3-Embedding-0.6B` MRL 768d + L2 renorm).
pub trait EmbeddingProvider: Send + Sync {
    fn embed_768(&self, text: &str) -> Result<Vec<f32>, DomainError>;
}

/// 7. Stage-2 rerank provider (`bge-reranker-v2-m3` INT8).
pub trait RerankProvider: Send + Sync {
    fn score(&self, query: &str, candidates: &[String]) -> Result<Vec<f32>, DomainError>;
}

/// 8. OCR provider (`doc_ingest_worker_py`, zero PyTorch).
pub trait OcrProvider: Send + Sync {
    fn extract_text(&self, document_bytes: &[u8]) -> Result<String, DomainError>;
}

/// 9. PII scrubber parameterized by ISO 639-1 `LanguageCode`.
pub trait PiiScrubber: Send + Sync {
    fn scrub(&self, text: &str, lang: LanguageCode) -> Result<String, DomainError>;
}

/// 10. Ephemeral intra-meeting speaker diarization (`diarization_enabled = 0` default).
pub trait DiarizationProvider: Send + Sync {
    fn diarize(&self, pcm_16k_mono: &[i16]) -> Result<Vec<(u64, u64, String)>, DomainError>;
}

/// 11. Vector store (`sqlite-vec 0.1.9` INT8[768] or optional F4.0 Qdrant).
pub trait VectorStore: Send + Sync {
    fn search(
        &self,
        ctx: &ScopedUserCtx,
        embedding: &[f32],
        top_k: usize,
    ) -> Result<Vec<String>, DomainError>;
}

/// 12. Primary encrypted vault repository (`nuka_vault.db`) requiring `ScopedUserCtx`.
pub trait VaultRepository: Send + Sync {
    fn get_encrypted_record(
        &self,
        ctx: &ScopedUserCtx,
        record_id: &str,
    ) -> Result<Option<Vec<u8>>, DomainError>;
}

/// 13. Ephemeral third-party repository (`nuka_ephemeral.db`, `TERCEROS` only).
pub trait EphemeralRepository: Send + Sync {
    fn get_ephemeral_record(
        &self,
        ctx: &ScopedUserCtx,
        record_id: &str,
    ) -> Result<Option<Vec<u8>>, DomainError>;
}

/// 14. Append-only HMAC-chained audit log repository and epoch seals.
pub trait AuditLogRepository: Send + Sync {
    fn append_event(&self, ctx: &ScopedUserCtx, event_json: &str) -> Result<u64, DomainError>;
}

/// 15. Cryptographic primitives port (HKDF, AEAD, STREAM, ES256, Ed25519, NUKT).
pub trait CryptoProvider: Send + Sync {
    fn sha256(&self, data: &[u8]) -> [u8; 32];
}

/// 16. Encrypted tombstone ledger (`tombstones_ledger.enc`, `NUKT`).
pub trait TombstoneLedger: Send + Sync {
    fn append_tombstone(&self, subject_hash: &[u8; 32]) -> Result<(), DomainError>;
}

/// 17. Corporate mail provider (F4.0 B2B `pack-corporate`, zero IMAP, BYO-OAuth).
pub trait MailProvider: Send + Sync {
    fn list_subject_ids(&self, ctx: &ScopedUserCtx) -> Result<Vec<String>, DomainError>;
}

/// 18. Calendar provider (`pack-personal`, CalDAV priority, BYO-OAuth).
pub trait CalendarProvider: Send + Sync {
    fn list_event_ids(&self, ctx: &ScopedUserCtx) -> Result<Vec<String>, DomainError>;
}

/// 19. Search provider (`pack-search`, BYO SearXNG).
pub trait SearchProvider: Send + Sync {
    fn search(&self, scrubbed_query: &str) -> Result<Vec<String>, DomainError>;
}

/// 20. Smart home bridge (`pack-domotics`, HA `:8123` + Wyoming).
pub trait SmartHomeBridge: Send + Sync {
    fn call_allowlisted_service(&self, domain: &str, service: &str) -> Result<(), DomainError>;
}

/// 21. Push notification provider (`UnifiedPush/ntfy`, opaque `wake_id`).
pub trait PushProvider: Send + Sync {
    fn send_opaque_wake(&self, target: &str, wake_id: &str) -> Result<(), DomainError>;
}

/// 22. Isolated Linux sandbox runner (`bwrap` + AppArmor + `seccomp` + cgroup v2).
pub trait SandboxRunner: Send + Sync {
    fn execute_isolated(&self, profile: &str, payload: &[u8]) -> Result<Vec<u8>, DomainError>;
}

/// 23. F4.0 TUF 2-of-3 OTA manifest verifier and rollback updater.
pub trait OtaUpdater: Send + Sync {
    fn verify_manifest(&self, manifest_bytes: &[u8]) -> Result<(), DomainError>;
}

/// 24. Mandatory deterministic time source (zero direct wall-clock calls outside `SystemClock`).
pub trait Clock: Send + Sync {
    fn now_unix_millis(&self) -> i64;
}

/// Deterministic in-memory clock for unit and integration tests.
pub struct FakeClock {
    unix_millis: AtomicI64,
}

impl FakeClock {
    pub const fn new(initial_unix_millis: i64) -> Self {
        Self {
            unix_millis: AtomicI64::new(initial_unix_millis),
        }
    }

    pub fn advance_millis(&self, delta: i64) -> i64 {
        self.unix_millis.fetch_add(delta, Ordering::SeqCst) + delta
    }

    pub fn set_millis(&self, value: i64) {
        self.unix_millis.store(value, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_unix_millis(&self) -> i64 {
        self.unix_millis.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_clock_is_deterministic() {
        let clock = FakeClock::new(1_700_000_000_000);
        assert_eq!(clock.now_unix_millis(), 1_700_000_000_000);
        assert_eq!(clock.advance_millis(500), 1_700_000_000_500);
        assert_eq!(clock.now_unix_millis(), 1_700_000_000_500);
        clock.set_millis(42);
        assert_eq!(clock.now_unix_millis(), 42);
    }
}
