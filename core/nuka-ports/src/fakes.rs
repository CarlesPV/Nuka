//! Deterministic in-memory fakes for all 24 `nuka-ports` traits.
//! Zero network, zero filesystem I/O, zero GPU, controllable failure injection.

use std::collections::BTreeMap;
use std::sync::Mutex;

use nuka_domain::{DomainError, LanguageCode, ScopedUserCtx};

use crate::{
    AudioDecoder, AuditLogRepository, CalendarProvider, Clock, CryptoProvider, DiarizationProvider,
    EmbeddingProvider, EphemeralRepository, FakeClock, LlmProvider, MailProvider, OcrProvider,
    OtaUpdater, PiiScrubber, PushProvider, RerankProvider, SandboxRunner, SearchProvider,
    SmartHomeBridge, SttProvider, TombstoneLedger, TtsProvider, VaultRepository, VectorStore,
    VisionProvider,
};

fn take_error(slot: &Mutex<Option<DomainError>>) -> Option<DomainError> {
    slot.lock().ok().and_then(|g| g.clone())
}

fn set_error(slot: &Mutex<Option<DomainError>>, err: DomainError) {
    if let Ok(mut g) = slot.lock() {
        *g = Some(err);
    }
}

fn scope_key(ctx: &ScopedUserCtx, record_id: &str) -> (String, String, String) {
    (
        ctx.tenant_id().as_str().to_owned(),
        ctx.owner_user_id().as_str().to_owned(),
        record_id.to_owned(),
    )
}

/// 1. Deterministic fake for `LlmProvider`.
#[derive(Debug, Default)]
pub struct FakeLlmProvider {
    model_id: String,
    canned_response: String,
    fail: Mutex<Option<DomainError>>,
    erase_fail: Mutex<Option<DomainError>>,
    erase_calls: Mutex<Vec<u32>>,
}

impl FakeLlmProvider {
    pub fn new(model_id: impl Into<String>, canned_response: impl Into<String>) -> Self {
        Self {
            model_id: model_id.into(),
            canned_response: canned_response.into(),
            fail: Mutex::new(None),
            erase_fail: Mutex::new(None),
            erase_calls: Mutex::new(Vec::new()),
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }

    pub fn fail_erase_with(&self, err: DomainError) {
        set_error(&self.erase_fail, err);
    }

    pub fn erase_calls(&self) -> Vec<u32> {
        self.erase_calls
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl LlmProvider for FakeLlmProvider {
    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn complete(&self, _prompt: &str, _enable_thinking: bool) -> Result<String, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        Ok(self.canned_response.clone())
    }

    fn erase_slot(&self, slot_id: u32) -> Result<(), DomainError> {
        if let Ok(mut calls) = self.erase_calls.lock() {
            calls.push(slot_id);
        }
        if let Some(err) = take_error(&self.erase_fail) {
            return Err(err);
        }
        Ok(())
    }
}

/// 2. Deterministic fake for `VisionProvider`.
#[derive(Debug, Default)]
pub struct FakeVisionProvider {
    canned_output: String,
    fail: Mutex<Option<DomainError>>,
}

impl FakeVisionProvider {
    pub fn new(canned_output: impl Into<String>) -> Self {
        Self {
            canned_output: canned_output.into(),
            fail: Mutex::new(None),
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl VisionProvider for FakeVisionProvider {
    fn analyze_image(&self, _image_bytes: &[u8], _prompt: &str) -> Result<String, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        Ok(self.canned_output.clone())
    }
}

/// 3. Deterministic fake for `SttProvider`.
#[derive(Debug, Default)]
pub struct FakeSttProvider {
    canned_transcript: String,
    fail: Mutex<Option<DomainError>>,
}

impl FakeSttProvider {
    pub fn new(canned_transcript: impl Into<String>) -> Self {
        Self {
            canned_transcript: canned_transcript.into(),
            fail: Mutex::new(None),
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl SttProvider for FakeSttProvider {
    fn transcribe(
        &self,
        _pcm_16k_mono: &[i16],
        _lang: LanguageCode,
    ) -> Result<String, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        Ok(self.canned_transcript.clone())
    }
}

/// 4. Deterministic fake for `TtsProvider`.
#[derive(Debug, Default)]
pub struct FakeTtsProvider {
    canned_audio: Vec<f32>,
    fail: Mutex<Option<DomainError>>,
}

impl FakeTtsProvider {
    pub fn new(canned_audio: Vec<f32>) -> Self {
        Self {
            canned_audio,
            fail: Mutex::new(None),
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl TtsProvider for FakeTtsProvider {
    fn synthesize(&self, _text: &str, _lang: LanguageCode) -> Result<Vec<f32>, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        Ok(self.canned_audio.clone())
    }
}

/// 5. Deterministic fake for `AudioDecoder`.
#[derive(Debug, Default)]
pub struct FakeAudioDecoder {
    canned_pcm: Vec<i16>,
    fail: Mutex<Option<DomainError>>,
}

impl FakeAudioDecoder {
    pub fn new(canned_pcm: Vec<i16>) -> Self {
        Self {
            canned_pcm,
            fail: Mutex::new(None),
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl AudioDecoder for FakeAudioDecoder {
    fn decode_to_pcm_16k(&self, _input_bytes: &[u8]) -> Result<Vec<i16>, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        Ok(self.canned_pcm.clone())
    }
}

/// 6. Deterministic fake for `EmbeddingProvider`.
#[derive(Debug, Default)]
pub struct FakeEmbeddingProvider {
    canned_embedding: Vec<f32>,
    fail: Mutex<Option<DomainError>>,
}

impl FakeEmbeddingProvider {
    pub fn new(canned_embedding: Vec<f32>) -> Self {
        Self {
            canned_embedding,
            fail: Mutex::new(None),
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl EmbeddingProvider for FakeEmbeddingProvider {
    fn embed_768(&self, _text: &str) -> Result<Vec<f32>, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        Ok(self.canned_embedding.clone())
    }
}

/// 7. Deterministic fake for `RerankProvider`.
#[derive(Debug, Default)]
pub struct FakeRerankProvider {
    canned_scores: Vec<f32>,
    fail: Mutex<Option<DomainError>>,
}

impl FakeRerankProvider {
    pub fn new(canned_scores: Vec<f32>) -> Self {
        Self {
            canned_scores,
            fail: Mutex::new(None),
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl RerankProvider for FakeRerankProvider {
    fn score(&self, _query: &str, _candidates: &[String]) -> Result<Vec<f32>, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        Ok(self.canned_scores.clone())
    }
}

/// 8. Deterministic fake for `OcrProvider`.
#[derive(Debug, Default)]
pub struct FakeOcrProvider {
    canned_text: String,
    fail: Mutex<Option<DomainError>>,
}

impl FakeOcrProvider {
    pub fn new(canned_text: impl Into<String>) -> Self {
        Self {
            canned_text: canned_text.into(),
            fail: Mutex::new(None),
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl OcrProvider for FakeOcrProvider {
    fn extract_text(&self, _document_bytes: &[u8]) -> Result<String, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        Ok(self.canned_text.clone())
    }
}

/// 9. Deterministic fake for `PiiScrubber`.
#[derive(Debug, Default)]
pub struct FakePiiScrubber {
    canned_scrubbed: String,
    fail: Mutex<Option<DomainError>>,
}

impl FakePiiScrubber {
    pub fn new(canned_scrubbed: impl Into<String>) -> Self {
        Self {
            canned_scrubbed: canned_scrubbed.into(),
            fail: Mutex::new(None),
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl PiiScrubber for FakePiiScrubber {
    fn scrub(&self, _text: &str, _lang: LanguageCode) -> Result<String, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        Ok(self.canned_scrubbed.clone())
    }
}

/// 10. Deterministic fake for `DiarizationProvider`.
#[derive(Debug, Default)]
pub struct FakeDiarizationProvider {
    canned_segments: Vec<(u64, u64, String)>,
    fail: Mutex<Option<DomainError>>,
}

impl FakeDiarizationProvider {
    pub fn new(canned_segments: Vec<(u64, u64, String)>) -> Self {
        Self {
            canned_segments,
            fail: Mutex::new(None),
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl DiarizationProvider for FakeDiarizationProvider {
    fn diarize(&self, _pcm_16k_mono: &[i16]) -> Result<Vec<(u64, u64, String)>, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        Ok(self.canned_segments.clone())
    }
}

/// 11. Deterministic fake for `VectorStore`.
#[derive(Debug, Default)]
pub struct FakeVectorStore {
    canned_ids: Vec<String>,
    fail: Mutex<Option<DomainError>>,
}

impl FakeVectorStore {
    pub fn new(canned_ids: Vec<String>) -> Self {
        Self {
            canned_ids,
            fail: Mutex::new(None),
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl VectorStore for FakeVectorStore {
    fn search(
        &self,
        _ctx: &ScopedUserCtx,
        _embedding: &[f32],
        top_k: usize,
    ) -> Result<Vec<String>, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        Ok(self.canned_ids.iter().take(top_k).cloned().collect())
    }
}

/// 12. Deterministic fake for `VaultRepository`.
#[derive(Debug, Default)]
pub struct FakeVaultRepository {
    records: Mutex<BTreeMap<(String, String, String), Vec<u8>>>,
    fail: Mutex<Option<DomainError>>,
}

impl FakeVaultRepository {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, ctx: &ScopedUserCtx, record_id: impl Into<String>, value: Vec<u8>) {
        if let Ok(mut map) = self.records.lock() {
            map.insert(scope_key(ctx, &record_id.into()), value);
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl VaultRepository for FakeVaultRepository {
    fn get_encrypted_record(
        &self,
        ctx: &ScopedUserCtx,
        record_id: &str,
    ) -> Result<Option<Vec<u8>>, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        let map = self
            .records
            .lock()
            .map_err(|_| DomainError::PortFailure("vault fake lock poisoned".to_owned()))?;
        Ok(map.get(&scope_key(ctx, record_id)).cloned())
    }
}

/// 13. Deterministic fake for `EphemeralRepository`.
#[derive(Debug, Default)]
pub struct FakeEphemeralRepository {
    records: Mutex<BTreeMap<(String, String, String), Vec<u8>>>,
    fail: Mutex<Option<DomainError>>,
}

impl FakeEphemeralRepository {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, ctx: &ScopedUserCtx, record_id: impl Into<String>, value: Vec<u8>) {
        if let Ok(mut map) = self.records.lock() {
            map.insert(scope_key(ctx, &record_id.into()), value);
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl EphemeralRepository for FakeEphemeralRepository {
    fn get_ephemeral_record(
        &self,
        ctx: &ScopedUserCtx,
        record_id: &str,
    ) -> Result<Option<Vec<u8>>, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        let map = self
            .records
            .lock()
            .map_err(|_| DomainError::PortFailure("ephemeral fake lock poisoned".to_owned()))?;
        Ok(map.get(&scope_key(ctx, record_id)).cloned())
    }
}

/// 14. Deterministic fake for `AuditLogRepository`.
#[derive(Debug, Default)]
pub struct FakeAuditLogRepository {
    events: Mutex<Vec<(ScopedUserCtx, String)>>,
    fail: Mutex<Option<DomainError>>,
}

impl FakeAuditLogRepository {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn recorded_events(&self) -> Vec<(ScopedUserCtx, String)> {
        self.events.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl AuditLogRepository for FakeAuditLogRepository {
    fn append_event(&self, ctx: &ScopedUserCtx, event_json: &str) -> Result<u64, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        let mut events = self
            .events
            .lock()
            .map_err(|_| DomainError::PortFailure("audit fake lock poisoned".to_owned()))?;
        events.push((ctx.clone(), event_json.to_owned()));
        Ok(events.len() as u64)
    }
}

/// 15. Deterministic fake for `CryptoProvider`.
#[derive(Debug, Default)]
pub struct FakeCryptoProvider {
    canned_digest: [u8; 32],
}

impl FakeCryptoProvider {
    pub fn new(canned_digest: [u8; 32]) -> Self {
        Self { canned_digest }
    }
}

impl CryptoProvider for FakeCryptoProvider {
    fn sha256(&self, _data: &[u8]) -> [u8; 32] {
        self.canned_digest
    }
}

/// 16. Deterministic fake for `TombstoneLedger`.
#[derive(Debug, Default)]
pub struct FakeTombstoneLedger {
    hashes: Mutex<Vec<[u8; 32]>>,
    fail: Mutex<Option<DomainError>>,
}

impl FakeTombstoneLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn hashes(&self) -> Vec<[u8; 32]> {
        self.hashes.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl TombstoneLedger for FakeTombstoneLedger {
    fn append_tombstone(&self, subject_hash: &[u8; 32]) -> Result<(), DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        let mut guard = self
            .hashes
            .lock()
            .map_err(|_| DomainError::PortFailure("tombstone fake lock poisoned".to_owned()))?;
        guard.push(*subject_hash);
        Ok(())
    }
}

/// 17. Deterministic fake for `MailProvider`.
#[derive(Debug, Default)]
pub struct FakeMailProvider {
    canned_ids: Vec<String>,
    fail: Mutex<Option<DomainError>>,
}

impl FakeMailProvider {
    pub fn new(canned_ids: Vec<String>) -> Self {
        Self {
            canned_ids,
            fail: Mutex::new(None),
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl MailProvider for FakeMailProvider {
    fn list_subject_ids(&self, _ctx: &ScopedUserCtx) -> Result<Vec<String>, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        Ok(self.canned_ids.clone())
    }
}

/// 18. Deterministic fake for `CalendarProvider`.
#[derive(Debug, Default)]
pub struct FakeCalendarProvider {
    canned_ids: Vec<String>,
    fail: Mutex<Option<DomainError>>,
}

impl FakeCalendarProvider {
    pub fn new(canned_ids: Vec<String>) -> Self {
        Self {
            canned_ids,
            fail: Mutex::new(None),
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl CalendarProvider for FakeCalendarProvider {
    fn list_event_ids(&self, _ctx: &ScopedUserCtx) -> Result<Vec<String>, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        Ok(self.canned_ids.clone())
    }
}

/// 19. Deterministic fake for `SearchProvider`.
#[derive(Debug, Default)]
pub struct FakeSearchProvider {
    canned_results: Vec<String>,
    fail: Mutex<Option<DomainError>>,
}

impl FakeSearchProvider {
    pub fn new(canned_results: Vec<String>) -> Self {
        Self {
            canned_results,
            fail: Mutex::new(None),
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl SearchProvider for FakeSearchProvider {
    fn search(&self, _scrubbed_query: &str) -> Result<Vec<String>, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        Ok(self.canned_results.clone())
    }
}

/// 20. Deterministic fake for `SmartHomeBridge`.
#[derive(Debug, Default)]
pub struct FakeSmartHomeBridge {
    calls: Mutex<Vec<(String, String)>>,
    fail: Mutex<Option<DomainError>>,
}

impl FakeSmartHomeBridge {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn recorded_calls(&self) -> Vec<(String, String)> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl SmartHomeBridge for FakeSmartHomeBridge {
    fn call_allowlisted_service(&self, domain: &str, service: &str) -> Result<(), DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        let mut guard = self
            .calls
            .lock()
            .map_err(|_| DomainError::PortFailure("ha fake lock poisoned".to_owned()))?;
        guard.push((domain.to_owned(), service.to_owned()));
        Ok(())
    }
}

/// 21. Deterministic fake for `PushProvider`.
#[derive(Debug, Default)]
pub struct FakePushProvider {
    wakes: Mutex<Vec<(String, String)>>,
    fail: Mutex<Option<DomainError>>,
}

impl FakePushProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn recorded_wakes(&self) -> Vec<(String, String)> {
        self.wakes.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl PushProvider for FakePushProvider {
    fn send_opaque_wake(&self, target: &str, wake_id: &str) -> Result<(), DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        let mut guard = self
            .wakes
            .lock()
            .map_err(|_| DomainError::PortFailure("push fake lock poisoned".to_owned()))?;
        guard.push((target.to_owned(), wake_id.to_owned()));
        Ok(())
    }
}

/// 22. Deterministic fake for `SandboxRunner`.
#[derive(Debug, Default)]
pub struct FakeSandboxRunner {
    canned_output: Vec<u8>,
    fail: Mutex<Option<DomainError>>,
}

impl FakeSandboxRunner {
    pub fn new(canned_output: Vec<u8>) -> Self {
        Self {
            canned_output,
            fail: Mutex::new(None),
        }
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl SandboxRunner for FakeSandboxRunner {
    fn execute_isolated(&self, _profile: &str, _payload: &[u8]) -> Result<Vec<u8>, DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        Ok(self.canned_output.clone())
    }
}

/// 23. Deterministic fake for `OtaUpdater`.
#[derive(Debug, Default)]
pub struct FakeOtaUpdater {
    fail: Mutex<Option<DomainError>>,
}

impl FakeOtaUpdater {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn fail_with(&self, err: DomainError) {
        set_error(&self.fail, err);
    }
}

impl OtaUpdater for FakeOtaUpdater {
    fn verify_manifest(&self, _manifest_bytes: &[u8]) -> Result<(), DomainError> {
        if let Some(err) = take_error(&self.fail) {
            return Err(err);
        }
        Ok(())
    }
}

/// 24. Re-export `FakeClock` implementing `Clock`.
pub fn fake_clock_at(unix_millis: i64) -> FakeClock {
    FakeClock::new(unix_millis)
}

/// Compile-time witness helper asserting all 24 trait bounds are satisfied.
pub fn assert_all_24_fakes_implement_ports<
    T1: LlmProvider,
    T2: VisionProvider,
    T3: SttProvider,
    T4: TtsProvider,
    T5: AudioDecoder,
    T6: EmbeddingProvider,
    T7: RerankProvider,
    T8: OcrProvider,
    T9: PiiScrubber,
    T10: DiarizationProvider,
    T11: VectorStore,
    T12: VaultRepository,
    T13: EphemeralRepository,
    T14: AuditLogRepository,
    T15: CryptoProvider,
    T16: TombstoneLedger,
    T17: MailProvider,
    T18: CalendarProvider,
    T19: SearchProvider,
    T20: SmartHomeBridge,
    T21: PushProvider,
    T22: SandboxRunner,
    T23: OtaUpdater,
    T24: Clock,
>() {
}
