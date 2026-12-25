//! Gate 1 (TDD Red) test suite for all 24 `nuka-ports` deterministic fakes.
//! Zero network, zero filesystem I/O, zero GPU, deterministic `FakeClock`.

use nuka_domain::{DomainError, LanguageCode, ScopedUserCtx, TenantId, UserId};
use nuka_ports::fakes::{
    FakeAudioDecoder, FakeAuditLogRepository, FakeCalendarProvider, FakeCryptoProvider,
    FakeDiarizationProvider, FakeEmbeddingProvider, FakeEphemeralRepository, FakeLlmProvider,
    FakeMailProvider, FakeOcrProvider, FakeOtaUpdater, FakePiiScrubber, FakePushProvider,
    FakeRerankProvider, FakeSandboxRunner, FakeSearchProvider, FakeSmartHomeBridge,
    FakeSttProvider, FakeTombstoneLedger, FakeTtsProvider, FakeVaultRepository, FakeVectorStore,
    FakeVisionProvider, assert_all_24_fakes_implement_ports, fake_clock_at,
};
use nuka_ports::{
    AudioDecoder, AuditLogRepository, CalendarProvider, Clock, CryptoProvider, DiarizationProvider,
    EmbeddingProvider, EphemeralRepository, FakeClock, LlmProvider, MailProvider, OcrProvider,
    OtaUpdater, PiiScrubber, PushProvider, RerankProvider, SandboxRunner, SearchProvider,
    SmartHomeBridge, SttProvider, TombstoneLedger, TtsProvider, VaultRepository, VectorStore,
    VisionProvider,
};

fn ctx() -> ScopedUserCtx {
    ScopedUserCtx::new(
        TenantId::new("tnt_test").unwrap(),
        UserId::new("usr_owner").unwrap(),
    )
}

#[test]
fn compile_time_witness_covers_all_24_ports() {
    assert_all_24_fakes_implement_ports::<
        FakeLlmProvider,
        FakeVisionProvider,
        FakeSttProvider,
        FakeTtsProvider,
        FakeAudioDecoder,
        FakeEmbeddingProvider,
        FakeRerankProvider,
        FakeOcrProvider,
        FakePiiScrubber,
        FakeDiarizationProvider,
        FakeVectorStore,
        FakeVaultRepository,
        FakeEphemeralRepository,
        FakeAuditLogRepository,
        FakeCryptoProvider,
        FakeTombstoneLedger,
        FakeMailProvider,
        FakeCalendarProvider,
        FakeSearchProvider,
        FakeSmartHomeBridge,
        FakePushProvider,
        FakeSandboxRunner,
        FakeOtaUpdater,
        FakeClock,
    >();
}

#[test]
fn ai_and_media_fakes_return_canned_values_and_inject_failures() {
    let err = DomainError::PortFailure("injected".to_owned());

    let llm = FakeLlmProvider::new("mock-llm", "hello");
    assert_eq!(llm.model_id(), "mock-llm");
    assert_eq!(llm.complete("hi", false).unwrap(), "hello");
    llm.fail_with(err.clone());
    assert!(llm.complete("hi", true).is_err());

    let vis = FakeVisionProvider::new("vision-ok");
    assert_eq!(vis.analyze_image(b"png", "describe").unwrap(), "vision-ok");
    vis.fail_with(err.clone());
    assert!(vis.analyze_image(b"png", "describe").is_err());

    let stt = FakeSttProvider::new("hola");
    assert_eq!(stt.transcribe(&[0, 1], LanguageCode::Es).unwrap(), "hola");
    stt.fail_with(err.clone());
    assert!(stt.transcribe(&[0, 1], LanguageCode::Es).is_err());

    let tts = FakeTtsProvider::new(vec![0.1, -0.1]);
    assert_eq!(
        tts.synthesize("hola", LanguageCode::Es).unwrap(),
        vec![0.1, -0.1]
    );
    tts.fail_with(err.clone());
    assert!(tts.synthesize("hola", LanguageCode::Es).is_err());

    let dec = FakeAudioDecoder::new(vec![10, -10]);
    assert_eq!(dec.decode_to_pcm_16k(b"wav").unwrap(), vec![10, -10]);
    dec.fail_with(err.clone());
    assert!(dec.decode_to_pcm_16k(b"wav").is_err());

    let emb = FakeEmbeddingProvider::new(vec![0.0; 768]);
    assert_eq!(emb.embed_768("doc").unwrap().len(), 768);
    emb.fail_with(err.clone());
    assert!(emb.embed_768("doc").is_err());

    let rerank = FakeRerankProvider::new(vec![0.9, 0.2]);
    assert_eq!(
        rerank.score("q", &["a".into(), "b".into()]).unwrap(),
        vec![0.9, 0.2]
    );
    rerank.fail_with(err.clone());
    assert!(rerank.score("q", &[]).is_err());

    let ocr = FakeOcrProvider::new("extracted");
    assert_eq!(ocr.extract_text(b"pdf").unwrap(), "extracted");
    ocr.fail_with(err.clone());
    assert!(ocr.extract_text(b"pdf").is_err());

    let pii = FakePiiScrubber::new("[REDACTED]");
    assert_eq!(pii.scrub("secret", LanguageCode::Es).unwrap(), "[REDACTED]");
    pii.fail_with(err.clone());
    assert!(pii.scrub("secret", LanguageCode::Es).is_err());

    let diar = FakeDiarizationProvider::new(vec![(0, 1000, "spk_0".to_owned())]);
    assert_eq!(diar.diarize(&[0; 160]).unwrap().len(), 1);
    diar.fail_with(err);
    assert!(diar.diarize(&[0; 160]).is_err());
}

#[test]
fn storage_crypto_and_integration_fakes_are_deterministic_and_scoped() {
    let scope = ctx();
    let other_scope = ScopedUserCtx::new(
        TenantId::new("tnt_test").unwrap(),
        UserId::new("usr_other").unwrap(),
    );
    let err = DomainError::PortFailure("boom".to_owned());

    let vec_store = FakeVectorStore::new(vec!["chk_1".into(), "chk_2".into()]);
    assert_eq!(vec_store.search(&scope, &[0.0; 768], 2).unwrap().len(), 2);
    vec_store.fail_with(err.clone());
    assert!(vec_store.search(&scope, &[0.0; 768], 2).is_err());

    let vault = FakeVaultRepository::new();
    vault.insert(&scope, "rec_1", b"sealed".to_vec());
    assert_eq!(
        vault.get_encrypted_record(&scope, "rec_1").unwrap(),
        Some(b"sealed".to_vec())
    );
    assert_eq!(
        vault.get_encrypted_record(&other_scope, "rec_1").unwrap(),
        None
    );
    vault.fail_with(err.clone());
    assert!(vault.get_encrypted_record(&scope, "rec_1").is_err());

    let eph = FakeEphemeralRepository::new();
    eph.insert(&scope, "eph_1", b"tmp".to_vec());
    assert_eq!(
        eph.get_ephemeral_record(&scope, "eph_1").unwrap(),
        Some(b"tmp".to_vec())
    );
    assert_eq!(
        eph.get_ephemeral_record(&other_scope, "eph_1").unwrap(),
        None
    );

    let audit = FakeAuditLogRepository::new();
    let seq = audit.append_event(&scope, r#"{"event":"ok"}"#).unwrap();
    assert_eq!(seq, 1);
    assert_eq!(audit.recorded_events().len(), 1);

    let crypto = FakeCryptoProvider::new([0xAA; 32]);
    assert_eq!(crypto.sha256(b"data"), [0xAA; 32]);

    let tomb = FakeTombstoneLedger::new();
    tomb.append_tombstone(&[0x11; 32]).unwrap();
    assert_eq!(tomb.hashes(), vec![[0x11; 32]]);

    let mail = FakeMailProvider::new(vec!["m1".into()]);
    assert_eq!(mail.list_subject_ids(&scope).unwrap(), vec!["m1"]);

    let cal = FakeCalendarProvider::new(vec!["e1".into()]);
    assert_eq!(cal.list_event_ids(&scope).unwrap(), vec!["e1"]);

    let search = FakeSearchProvider::new(vec!["https://example.com".into()]);
    assert_eq!(search.search("rust").unwrap().len(), 1);

    let ha = FakeSmartHomeBridge::new();
    ha.call_allowlisted_service("light", "turn_on").unwrap();
    assert_eq!(ha.recorded_calls().len(), 1);

    let push = FakePushProvider::new();
    push.send_opaque_wake("dev_1", "wk_1").unwrap();
    assert_eq!(push.recorded_wakes().len(), 1);

    let sandbox = FakeSandboxRunner::new(b"out".to_vec());
    assert_eq!(sandbox.execute_isolated("mcp-a", b"in").unwrap(), b"out");

    let ota = FakeOtaUpdater::new();
    assert!(ota.verify_manifest(b"{}").is_ok());
    ota.fail_with(err);
    assert!(ota.verify_manifest(b"{}").is_err());

    let clock = fake_clock_at(1_700_000_000_000);
    assert_eq!(clock.now_unix_millis(), 1_700_000_000_000);
    clock.advance_millis(1_000);
    assert_eq!(clock.now_unix_millis(), 1_700_000_001_000);
}
