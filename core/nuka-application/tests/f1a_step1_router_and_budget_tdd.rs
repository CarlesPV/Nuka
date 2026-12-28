//! Gate 1 (TDD Red) tests for Phase 1A Step 1:
//! - `nuka_application::context_budget`
//! - `nuka_application::router`
//!
//! Strictly deterministic: uses `FakeClock` and in-memory `RecordingLlm`,
//! zero network calls, zero filesystem I/O, zero wall-clock reads.
//!
//! Expected L1 router LLM JSON contract:
//! `{"route":"FAST_CHAT|DEEP_REASONING|MULTIMODAL_SPECIALIST|MCP_AGENT|DETERMINISTIC","confidence_bps":0..=10000,"requires_tools":true|false}`

use std::collections::VecDeque;
use std::sync::Mutex;

use nuka_application::context_budget::{
    ContextBudget, ContextWindowProfile, TurnBudgetRequest, VlmBudgetRequest, estimate_tokens,
};
use nuka_application::router::{
    AttachmentKind, CascadeRouter, IntentRoute, L1_CONFIDENCE_THRESHOLD_BPS, MAX_TOOL_STEPS,
    RouterLevel, RouterRequest, SlotBoundaryKey, SlotBoundaryTracker,
};
use nuka_domain::{DomainError, LanguageCode, TaintState, TenantId, UserId};
use nuka_ports::{FakeClock, LlmProvider};
use proptest::prelude::*;

struct RecordingLlm {
    model_id: String,
    responses: Mutex<VecDeque<Result<String, DomainError>>>,
    complete_calls: Mutex<Vec<(String, bool)>>,
    erase_calls: Mutex<Vec<u32>>,
    erase_results: Mutex<VecDeque<Result<(), DomainError>>>,
}

impl RecordingLlm {
    fn new(responses: Vec<Result<String, DomainError>>) -> Self {
        Self {
            model_id: "qwen3.5-4b".to_owned(),
            responses: Mutex::new(VecDeque::from(responses)),
            complete_calls: Mutex::new(Vec::new()),
            erase_calls: Mutex::new(Vec::new()),
            erase_results: Mutex::new(VecDeque::new()),
        }
    }

    fn with_erase_results(self, results: Vec<Result<(), DomainError>>) -> Self {
        *self.erase_results.lock().unwrap() = VecDeque::from(results);
        self
    }

    fn complete_calls(&self) -> Vec<(String, bool)> {
        self.complete_calls.lock().unwrap().clone()
    }

    fn thinking_flags(&self) -> Vec<bool> {
        self.complete_calls
            .lock()
            .unwrap()
            .iter()
            .map(|(_, flag)| *flag)
            .collect()
    }

    fn erase_calls(&self) -> Vec<u32> {
        self.erase_calls.lock().unwrap().clone()
    }
}

impl LlmProvider for RecordingLlm {
    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn complete(&self, prompt: &str, enable_thinking: bool) -> Result<String, DomainError> {
        self.complete_calls
            .lock()
            .unwrap()
            .push((prompt.to_owned(), enable_thinking));
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| {
                Err(DomainError::PortFailure(
                    "no queued LLM response".to_owned(),
                ))
            })
    }

    fn erase_slot(&self, slot_id: u32) -> Result<(), DomainError> {
        self.erase_calls.lock().unwrap().push(slot_id);
        self.erase_results
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Ok(()))
    }
}

fn boundary(tenant: &str, user: &str, taint: TaintState, fork_epoch: u64) -> SlotBoundaryKey {
    boundary_conv(tenant, user, "conv_1", taint, fork_epoch)
}

fn boundary_conv(
    tenant: &str,
    user: &str,
    conversation_id: &str,
    taint: TaintState,
    fork_epoch: u64,
) -> SlotBoundaryKey {
    SlotBoundaryKey {
        tenant_id: TenantId::new(tenant).unwrap(),
        owner_user_id: UserId::new(user).unwrap(),
        conversation_id: conversation_id.to_owned(),
        taint,
        fork_epoch,
    }
}

fn test_nonce_provider() -> impl Fn() -> String + Send + Sync {
    let counter = std::sync::atomic::AtomicU64::new(0);
    move || {
        let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        format!(
            "{n:016x}{:016x}",
            n.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(17)
        )
    }
}

fn req(
    boundary: SlotBoundaryKey,
    user_text: &str,
    lang: &str,
    attachments: Vec<AttachmentKind>,
    requested_tool_steps: u8,
) -> RouterRequest {
    RouterRequest {
        boundary,
        user_text: user_text.to_owned(),
        detected_language_tag: lang.to_owned(),
        attachments,
        requested_tool_steps,
    }
}

// ---------------------------------------------------------------------------
// ContextBudget tests
// ---------------------------------------------------------------------------

#[test]
fn context_window_profiles_match_exact_token_limits_and_sums() {
    let l4 = ContextWindowProfile::Ctx4096.limits();
    assert_eq!(l4.total_tokens, 4096);
    assert_eq!(l4.system_and_tools_max, 650);
    assert_eq!(l4.rag_max, 1024);
    assert_eq!(l4.rag_top_k_inject_max, 4);
    assert_eq!(l4.rag_chunk_max_tokens, 256);
    assert_eq!(l4.history_max, 1100);
    assert_eq!(l4.query_max, 384);
    assert_eq!(l4.output_and_reasoning_max, 938);
    assert_eq!(l4.compaction_trigger_tokens, 3072);
    assert_eq!(l4.vlm_image_max_tokens, 768);
    assert_eq!(l4.vlm_history_max, 512);
    assert_eq!(
        l4.system_and_tools_max
            + l4.rag_max
            + l4.history_max
            + l4.query_max
            + l4.output_and_reasoning_max,
        4096
    );

    let l8 = ContextWindowProfile::Ctx8192.limits();
    assert_eq!(l8.total_tokens, 8192);
    assert_eq!(l8.system_and_tools_max, 900);
    assert_eq!(l8.rag_max, 2048);
    assert_eq!(l8.rag_top_k_inject_max, 8);
    assert_eq!(l8.rag_chunk_max_tokens, 256);
    assert_eq!(l8.history_max, 2800);
    assert_eq!(l8.query_max, 512);
    assert_eq!(l8.output_and_reasoning_max, 1932);
    assert_eq!(l8.compaction_trigger_tokens, 6144);
    assert_eq!(l8.vlm_image_max_tokens, 1024);
    assert_eq!(l8.vlm_history_max, 1024);
    assert_eq!(
        l8.system_and_tools_max
            + l8.rag_max
            + l8.history_max
            + l8.query_max
            + l8.output_and_reasoning_max,
        8192
    );

    assert_eq!(
        ContextWindowProfile::from_ctx_size(4096),
        Ok(ContextWindowProfile::Ctx4096)
    );
    assert_eq!(
        ContextWindowProfile::from_ctx_size(8192),
        Ok(ContextWindowProfile::Ctx8192)
    );
    assert!(ContextWindowProfile::from_ctx_size(0).is_err());
    assert!(ContextWindowProfile::from_ctx_size(2048).is_err());
    assert!(ContextWindowProfile::from_ctx_size(16384).is_err());
}

#[test]
fn estimate_tokens_is_zero_for_blank_deterministic_and_monotonic() {
    assert_eq!(estimate_tokens(""), 0);
    assert_eq!(estimate_tokens("   \t\n  "), 0);

    let short = "hola mundo";
    let medium = "hola mundo hoy hace buen dia";
    let long = "hola mundo hoy hace buen dia para revisar la arquitectura hexagonal de nuka";

    let t_short = estimate_tokens(short);
    assert_eq!(t_short, estimate_tokens(short));
    assert!(t_short > 0);
    assert!(estimate_tokens(medium) >= t_short);
    assert!(estimate_tokens(long) >= estimate_tokens(medium));
}

#[test]
fn compaction_triggers_strictly_above_threshold_for_both_profiles() {
    let b4 = ContextBudget::new(ContextWindowProfile::Ctx4096);
    // 650 + 1024 + 1014 + 384 = 3072 (exact threshold -> false)
    let at_4096 = b4
        .allocate_turn(&TurnBudgetRequest {
            system_and_tools_tokens: 650,
            rag_chunk_tokens: vec![256, 256, 256, 256],
            history_turn_tokens: vec![1014],
            query_tokens: 384,
        })
        .unwrap();
    assert_eq!(at_4096.profile, ContextWindowProfile::Ctx4096);
    assert!(!at_4096.needs_compaction);
    assert_eq!(at_4096.output_reserved, 938);
    assert_eq!(at_4096.total_reserved, 3072 + 938);

    // 650 + 1024 + 1015 + 384 = 3073 (strictly above threshold -> true)
    let above_4096 = b4
        .allocate_turn(&TurnBudgetRequest {
            system_and_tools_tokens: 650,
            rag_chunk_tokens: vec![256, 256, 256, 256],
            history_turn_tokens: vec![1015],
            query_tokens: 384,
        })
        .unwrap();
    assert!(above_4096.needs_compaction);
    assert!(above_4096.total_reserved <= 4096);

    let b8 = ContextBudget::new(ContextWindowProfile::Ctx8192);
    // 900 + 2048 + 2684 + 512 = 6144 (exact threshold -> false)
    let at_8192 = b8
        .allocate_turn(&TurnBudgetRequest {
            system_and_tools_tokens: 900,
            rag_chunk_tokens: vec![256; 8],
            history_turn_tokens: vec![2684],
            query_tokens: 512,
        })
        .unwrap();
    assert_eq!(at_8192.profile, ContextWindowProfile::Ctx8192);
    assert!(!at_8192.needs_compaction);
    assert_eq!(at_8192.output_reserved, 1932);
    assert_eq!(at_8192.total_reserved, 6144 + 1932);

    // 900 + 2048 + 2685 + 512 = 6145 (strictly above threshold -> true)
    let above_8192 = b8
        .allocate_turn(&TurnBudgetRequest {
            system_and_tools_tokens: 900,
            rag_chunk_tokens: vec![256; 8],
            history_turn_tokens: vec![2685],
            query_tokens: 512,
        })
        .unwrap();
    assert!(above_8192.needs_compaction);
    assert!(above_8192.total_reserved <= 8192);
}

#[test]
fn allocate_turn_fails_closed_on_oversized_system_or_query() {
    let b4 = ContextBudget::new(ContextWindowProfile::Ctx4096);
    assert!(
        b4.allocate_turn(&TurnBudgetRequest {
            system_and_tools_tokens: 651,
            rag_chunk_tokens: vec![],
            history_turn_tokens: vec![],
            query_tokens: 10,
        })
        .is_err()
    );
    assert!(
        b4.allocate_turn(&TurnBudgetRequest {
            system_and_tools_tokens: 100,
            rag_chunk_tokens: vec![],
            history_turn_tokens: vec![],
            query_tokens: 385,
        })
        .is_err()
    );

    let b8 = ContextBudget::new(ContextWindowProfile::Ctx8192);
    assert!(
        b8.allocate_turn(&TurnBudgetRequest {
            system_and_tools_tokens: 901,
            rag_chunk_tokens: vec![],
            history_turn_tokens: vec![],
            query_tokens: 10,
        })
        .is_err()
    );
    assert!(
        b8.allocate_turn(&TurnBudgetRequest {
            system_and_tools_tokens: 100,
            rag_chunk_tokens: vec![],
            history_turn_tokens: vec![],
            query_tokens: 513,
        })
        .is_err()
    );
}

#[test]
fn allocate_turn_clamps_rag_and_drops_oldest_history_deterministically() {
    let b4 = ContextBudget::new(ContextWindowProfile::Ctx4096);
    let alloc = b4
        .allocate_turn(&TurnBudgetRequest {
            system_and_tools_tokens: 300,
            rag_chunk_tokens: vec![256, 256, 256, 256, 256, 256],
            history_turn_tokens: vec![400, 400, 300, 250],
            query_tokens: 100,
        })
        .unwrap();

    assert_eq!(alloc.rag_chunks_included, 4);
    assert_eq!(alloc.rag_tokens_used, 1024);
    // Keeping newest turns within 1100: 250 + 300 + 400 = 950 (oldest 400 dropped)
    assert_eq!(alloc.history_turns_included, 3);
    assert_eq!(alloc.history_tokens_used, 950);
    assert_eq!(alloc.system_and_tools_used, 300);
    assert_eq!(alloc.query_used, 100);
    assert!(alloc.total_reserved <= 4096);

    // Oversized chunks must never push rag_tokens_used past rag_max
    let clamped = b4
        .allocate_turn(&TurnBudgetRequest {
            system_and_tools_tokens: 100,
            rag_chunk_tokens: vec![500, 500, 500, 500, 500],
            history_turn_tokens: vec![],
            query_tokens: 50,
        })
        .unwrap();
    assert!(clamped.rag_chunks_included <= 4);
    assert!(clamped.rag_tokens_used <= 1024);

    let b8 = ContextBudget::new(ContextWindowProfile::Ctx8192);
    let alloc8 = b8
        .allocate_turn(&TurnBudgetRequest {
            system_and_tools_tokens: 300,
            rag_chunk_tokens: vec![256; 12],
            history_turn_tokens: vec![1000, 1000, 1000],
            query_tokens: 100,
        })
        .unwrap();
    assert_eq!(alloc8.rag_chunks_included, 8);
    assert_eq!(alloc8.rag_tokens_used, 2048);
    assert_eq!(alloc8.history_turns_included, 2);
    assert_eq!(alloc8.history_tokens_used, 2000);
    assert!(alloc8.total_reserved <= 8192);
}

#[test]
fn allocate_vlm_turn_enforces_isolation_and_image_caps() {
    let b4 = ContextBudget::new(ContextWindowProfile::Ctx4096);
    let ok = b4
        .allocate_vlm_turn(&VlmBudgetRequest {
            system_tokens: 300,
            image_tokens: 768,
            history_turn_tokens: vec![300, 250, 200],
            query_tokens: 100,
            tools_requested: false,
            rag_chunks_requested: 0,
        })
        .unwrap();
    assert_eq!(ok.profile, ContextWindowProfile::Ctx4096);
    assert_eq!(ok.image_tokens, 768);
    // vlm_history_max = 512 -> keeps newest 200 + 250 = 450
    assert_eq!(ok.history_turns_included, 2);
    assert_eq!(ok.history_tokens_used, 450);
    assert!(ok.total_reserved <= 4096);

    // Reject tools_requested
    assert!(
        b4.allocate_vlm_turn(&VlmBudgetRequest {
            system_tokens: 100,
            image_tokens: 256,
            history_turn_tokens: vec![],
            query_tokens: 50,
            tools_requested: true,
            rag_chunks_requested: 0,
        })
        .is_err()
    );

    // Reject rag_chunks_requested > 0
    assert!(
        b4.allocate_vlm_turn(&VlmBudgetRequest {
            system_tokens: 100,
            image_tokens: 256,
            history_turn_tokens: vec![],
            query_tokens: 50,
            tools_requested: false,
            rag_chunks_requested: 1,
        })
        .is_err()
    );

    // Reject image_tokens > vlm_image_max_tokens
    assert!(
        b4.allocate_vlm_turn(&VlmBudgetRequest {
            system_tokens: 100,
            image_tokens: 769,
            history_turn_tokens: vec![],
            query_tokens: 50,
            tools_requested: false,
            rag_chunks_requested: 0,
        })
        .is_err()
    );

    let b8 = ContextBudget::new(ContextWindowProfile::Ctx8192);
    let ok8 = b8
        .allocate_vlm_turn(&VlmBudgetRequest {
            system_tokens: 400,
            image_tokens: 1024,
            history_turn_tokens: vec![600, 500, 400],
            query_tokens: 200,
            tools_requested: false,
            rag_chunks_requested: 0,
        })
        .unwrap();
    assert_eq!(ok8.history_tokens_used, 900);
    assert_eq!(ok8.history_turns_included, 2);
    assert!(ok8.total_reserved <= 8192);

    assert!(
        b8.allocate_vlm_turn(&VlmBudgetRequest {
            system_tokens: 100,
            image_tokens: 1025,
            history_turn_tokens: vec![],
            query_tokens: 50,
            tools_requested: false,
            rag_chunks_requested: 0,
        })
        .is_err()
    );
}

proptest! {
    #[test]
    fn allocate_turn_never_exceeds_profile_total_or_section_limits(
        use_8k in any::<bool>(),
        sys_frac in 0u32..=900u32,
        query_frac in 0u32..=512u32,
        rag_chunks in prop::collection::vec(0u32..=600u32, 0..16),
        history_turns in prop::collection::vec(0u32..=1500u32, 0..16),
    ) {
        let profile = if use_8k {
            ContextWindowProfile::Ctx8192
        } else {
            ContextWindowProfile::Ctx4096
        };
        let limits = profile.limits();
        let budget = ContextBudget::new(profile);
        let alloc = budget.allocate_turn(&TurnBudgetRequest {
            system_and_tools_tokens: sys_frac.min(limits.system_and_tools_max),
            rag_chunk_tokens: rag_chunks,
            history_turn_tokens: history_turns,
            query_tokens: query_frac.min(limits.query_max),
        }).unwrap();

        prop_assert!(alloc.total_reserved <= limits.total_tokens);
        prop_assert!(alloc.rag_chunks_included <= limits.rag_top_k_inject_max);
        prop_assert!(alloc.rag_tokens_used <= limits.rag_max);
        prop_assert!(alloc.history_tokens_used <= limits.history_max);
        prop_assert_eq!(alloc.output_reserved, limits.output_and_reasoning_max);
    }
}

// ---------------------------------------------------------------------------
// Router & SlotBoundaryTracker tests
// ---------------------------------------------------------------------------

#[test]
fn router_constants_and_intent_route_serde() {
    assert_eq!(MAX_TOOL_STEPS, 6);
    assert_eq!(L1_CONFIDENCE_THRESHOLD_BPS, 7000);
    assert_eq!(
        serde_json::to_string(&IntentRoute::Deterministic).unwrap(),
        "\"DETERMINISTIC\""
    );
    assert_eq!(
        serde_json::to_string(&IntentRoute::FastChat).unwrap(),
        "\"FAST_CHAT\""
    );
    assert_eq!(
        serde_json::to_string(&IntentRoute::DeepReasoning).unwrap(),
        "\"DEEP_REASONING\""
    );
    assert_eq!(
        serde_json::to_string(&IntentRoute::MultimodalSpecialist).unwrap(),
        "\"MULTIMODAL_SPECIALIST\""
    );
    assert_eq!(
        serde_json::to_string(&IntentRoute::McpAgent).unwrap(),
        "\"MCP_AGENT\""
    );
}

#[test]
fn level0_routes_shiny_commands_time_and_attachments_without_llm() {
    let clock = FakeClock::new(1_765_000_000_000);
    let llm = RecordingLlm::new(vec![]);
    let router = CascadeRouter::new(&clock, &llm, 0, test_nonce_provider());
    let clean = boundary("tnt_1", "usr_1", TaintState::Clean, 0);

    for phrase in ["Hola, Shiny", "hola shiny"] {
        let decision = router
            .route(&req(clean.clone(), phrase, "es", vec![], 0))
            .unwrap();
        assert_eq!(decision.route, IntentRoute::Deterministic);
        assert_eq!(decision.level, RouterLevel::Level0Deterministic);
        assert!(decision.shiny_easter_egg);
        assert!(!decision.requires_tools);
        assert_eq!(decision.routed_at_unix_millis, 1_765_000_000_000);
    }

    for cmd in ["/help", "/fork", "/status"] {
        let decision = router
            .route(&req(clean.clone(), cmd, "en", vec![], 0))
            .unwrap();
        assert_eq!(decision.route, IntentRoute::Deterministic);
        assert_eq!(decision.level, RouterLevel::Level0Deterministic);
        assert!(!decision.shiny_easter_egg);
    }

    for time_q in ["que hora es", "what time is it", "what is the date today"] {
        let decision = router
            .route(&req(clean.clone(), time_q, "es", vec![], 0))
            .unwrap();
        assert_eq!(decision.route, IntentRoute::Deterministic);
        assert_eq!(decision.level, RouterLevel::Level0Deterministic);
    }

    for kind in [
        AttachmentKind::Image,
        AttachmentKind::Audio,
        AttachmentKind::Document,
    ] {
        let decision = router
            .route(&req(clean.clone(), "analiza esto", "es", vec![kind], 0))
            .unwrap();
        assert_eq!(decision.route, IntentRoute::MultimodalSpecialist);
        assert_eq!(decision.level, RouterLevel::Level0Deterministic);
        assert!(!decision.requires_tools);
    }

    assert!(llm.complete_calls().is_empty());
}

#[test]
fn tainted_shiny_does_not_trigger_easter_egg_and_sets_blocks() {
    let clock = FakeClock::new(1_765_000_000_123);
    let llm = RecordingLlm::new(vec![Ok(
        r#"{"route":"FAST_CHAT","confidence_bps":9000,"requires_tools":false}"#.to_owned(),
    )]);
    let router = CascadeRouter::new(&clock, &llm, 0, test_nonce_provider());
    let tainted = boundary("tnt_1", "usr_1", TaintState::Tainted, 0);

    let decision = router
        .route(&req(tainted, "Hola, Shiny", "es", vec![], 0))
        .unwrap();
    assert!(!decision.shiny_easter_egg);
    assert!(decision.autonomous_search_blocked);
    assert!(decision.cloud_byo_blocked);
    assert_eq!(decision.routed_at_unix_millis, 1_765_000_000_123);
}

#[test]
fn level1_strips_think_and_succeeds_fast_with_thinking_disabled() {
    let clock = FakeClock::new(1_765_000_001_000);
    let llm = RecordingLlm::new(vec![Ok(
        "<think>internal chain of thought</think>\n{\"route\":\"DEEP_REASONING\",\"confidence_bps\":8400,\"requires_tools\":false}"
            .to_owned(),
    )]);
    let router = CascadeRouter::new(&clock, &llm, 0, test_nonce_provider());
    let clean = boundary("tnt_1", "usr_1", TaintState::Clean, 0);

    let decision = router
        .route(&req(
            clean,
            "compara dos estrategias de indexacion",
            "es",
            vec![],
            0,
        ))
        .unwrap();
    assert_eq!(decision.route, IntentRoute::DeepReasoning);
    assert_eq!(decision.level, RouterLevel::Level1SlmFast);
    assert_eq!(decision.confidence_bps, 8400);
    assert!(!decision.escalated_thinking);
    assert_eq!(decision.language, LanguageCode::Es);
    assert!(!decision.best_effort_language);
    assert_eq!(llm.thinking_flags(), vec![false]);
}

#[test]
fn level1_retries_once_without_thinking_then_escalates_on_low_confidence() {
    let clock = FakeClock::new(1_765_000_002_000);
    let llm = RecordingLlm::new(vec![
        Ok("not valid json".to_owned()),
        Ok(r#"{"route":"FAST_CHAT","confidence_bps":7500,"requires_tools":false}"#.to_owned()),
    ]);
    let router = CascadeRouter::new(&clock, &llm, 0, test_nonce_provider());
    let clean = boundary("tnt_1", "usr_1", TaintState::Clean, 0);

    let retry_ok = router
        .route(&req(clean.clone(), "resumeme esto", "es", vec![], 0))
        .unwrap();
    assert_eq!(retry_ok.route, IntentRoute::FastChat);
    assert_eq!(retry_ok.level, RouterLevel::Level1SlmFast);
    assert!(!retry_ok.escalated_thinking);
    assert_eq!(llm.thinking_flags(), vec![false, false]);

    let llm_esc = RecordingLlm::new(vec![
        Ok(r#"{"route":"DEEP_REASONING","confidence_bps":6500,"requires_tools":false}"#.to_owned()),
        Ok(r#"{"route":"DEEP_REASONING","confidence_bps":6999,"requires_tools":false}"#.to_owned()),
        Ok(r#"<think>thinking harder</think>{"route":"MCP_AGENT","confidence_bps":8200,"requires_tools":true}"#.to_owned()),
    ]);
    let router_esc = CascadeRouter::new(&clock, &llm_esc, 0, test_nonce_provider());
    let esc = router_esc
        .route(&req(clean, "busca mis citas de manana", "es", vec![], 2))
        .unwrap();
    assert_eq!(esc.route, IntentRoute::McpAgent);
    assert_eq!(esc.level, RouterLevel::Level1SlmEscalatedThinking);
    assert!(esc.escalated_thinking);
    assert!(esc.requires_tools);
    assert_eq!(llm_esc.thinking_flags(), vec![false, false, true]);
}

#[test]
fn level1_triple_failure_falls_back_safely_to_fast_chat_without_tools() {
    let clock = FakeClock::new(1_765_000_003_000);
    let llm = RecordingLlm::new(vec![
        Ok("bad json 1".to_owned()),
        Ok("bad json 2".to_owned()),
        Ok("bad json 3".to_owned()),
    ]);
    let router = CascadeRouter::new(&clock, &llm, 0, test_nonce_provider());
    let clean = boundary("tnt_1", "usr_1", TaintState::Clean, 0);

    let fallback = router
        .route(&req(clean, "haz algo complejo", "en", vec![], 3))
        .unwrap();
    assert_eq!(fallback.route, IntentRoute::FastChat);
    assert_eq!(fallback.level, RouterLevel::Level1FallbackSafe);
    assert!(!fallback.requires_tools);
    assert_eq!(llm.thinking_flags(), vec![false, false, true]);
}

#[test]
fn slot_boundary_tracker_erases_on_change_and_fails_closed_without_updating() {
    let llm = RecordingLlm::new(vec![]);
    let tracker = SlotBoundaryTracker::new(0);
    assert_eq!(tracker.slot_id(), 0);

    let b1 = boundary("tnt_1", "usr_1", TaintState::Clean, 0);
    let _ = tracker.ensure_boundary(&b1, &llm).unwrap();
    let count_after_init = llm.erase_calls().len();

    // Same boundary -> no erase
    assert!(!tracker.ensure_boundary(&b1, &llm).unwrap());
    assert_eq!(llm.erase_calls().len(), count_after_init);

    // Tenant change -> erase
    let b_tenant = boundary("tnt_2", "usr_1", TaintState::Clean, 0);
    let llm_ok = RecordingLlm::new(vec![]);
    assert!(tracker.ensure_boundary(&b_tenant, &llm_ok).unwrap());
    assert_eq!(llm_ok.erase_calls(), vec![0]);

    // User change -> erase
    let b_user = boundary("tnt_2", "usr_2", TaintState::Clean, 0);
    assert!(tracker.ensure_boundary(&b_user, &llm_ok).unwrap());
    assert_eq!(llm_ok.erase_calls(), vec![0, 0]);

    // Taint change Clean -> Tainted -> erase
    let b_taint = boundary("tnt_2", "usr_2", TaintState::Tainted, 0);
    assert!(tracker.ensure_boundary(&b_taint, &llm_ok).unwrap());
    assert_eq!(llm_ok.erase_calls(), vec![0, 0, 0]);

    // Fork epoch change with erase failure -> Err and occupant stays b_taint
    let b_fork = boundary("tnt_2", "usr_2", TaintState::Tainted, 1);
    let llm_fail = RecordingLlm::new(vec![])
        .with_erase_results(vec![Err(DomainError::PortFailure("kv down".to_owned()))]);
    assert!(tracker.ensure_boundary(&b_fork, &llm_fail).is_err());
    assert_eq!(llm_fail.erase_calls(), vec![0]);

    // Retrying b_fork must still attempt erase because cached occupant was NOT updated
    let llm_retry = RecordingLlm::new(vec![]);
    assert!(tracker.ensure_boundary(&b_fork, &llm_retry).unwrap());
    assert_eq!(llm_retry.erase_calls(), vec![0]);
}

#[test]
fn route_aborts_fail_closed_when_slot_erase_fails_and_never_calls_complete() {
    let clock = FakeClock::new(1_765_000_004_000);
    let llm = RecordingLlm::new(vec![Ok(
        r#"{"route":"FAST_CHAT","confidence_bps":9000,"requires_tools":false}"#.to_owned(),
    )]);
    let router = CascadeRouter::new(&clock, &llm, 0, test_nonce_provider());
    let b1 = boundary("tnt_1", "usr_1", TaintState::Clean, 0);
    let _ = router.route(&req(b1, "hola", "es", vec![], 0)).unwrap();

    let b2 = boundary("tnt_1", "usr_1", TaintState::Tainted, 0);
    let calls_before = llm.complete_calls().len();
    *llm.erase_results.lock().unwrap() =
        VecDeque::from(vec![Err(DomainError::PortFailure("erase 500".to_owned()))]);

    let res = router.route(&req(b2, "hola de nuevo", "es", vec![], 0));
    assert!(res.is_err());
    assert_eq!(llm.complete_calls().len(), calls_before);
}

#[test]
fn router_rejects_excessive_tool_steps_and_handles_unsupported_languages_best_effort() {
    let clock = FakeClock::new(1_765_000_005_000);
    let llm = RecordingLlm::new(vec![
        Ok(r#"{"route":"FAST_CHAT","confidence_bps":8800,"requires_tools":false}"#.to_owned()),
        Ok(r#"{"route":"FAST_CHAT","confidence_bps":8800,"requires_tools":false}"#.to_owned()),
    ]);
    let router = CascadeRouter::new(&clock, &llm, 0, test_nonce_provider());
    let clean = boundary("tnt_1", "usr_1", TaintState::Clean, 0);

    let err = router
        .route(&req(clean.clone(), "run many steps", "en", vec![], 7))
        .unwrap_err();
    assert!(matches!(err, DomainError::PolicyViolation(_)));
    assert!(llm.complete_calls().is_empty());

    let fr = router
        .route(&req(clean.clone(), "bonjour nuka", "fr", vec![], 0))
        .unwrap();
    assert_eq!(fr.language, LanguageCode::Fr);
    assert!(fr.best_effort_language);
    assert!(fr.cloud_byo_blocked);

    let unknown = router
        .route(&req(clean, "salut desconhecido", "zz", vec![], 0))
        .unwrap();
    assert_eq!(unknown.language, LanguageCode::Und);
    assert!(unknown.best_effort_language);
    assert!(unknown.cloud_byo_blocked);
}

#[test]
fn route_l0_returns_none_for_general_chat() {
    let clock = FakeClock::new(1_765_000_006_000);
    let llm = RecordingLlm::new(vec![]);
    let router = CascadeRouter::new(&clock, &llm, 0, test_nonce_provider());
    let clean = boundary("tnt_1", "usr_1", TaintState::Clean, 0);

    assert!(
        router
            .route_l0(&req(clean, "explicame como funciona rust", "es", vec![], 0))
            .is_none()
    );
    assert!(llm.complete_calls().is_empty());
}

#[test]
fn slot_boundary_erases_when_conversation_id_changes_for_same_tenant_and_user() {
    let llm = RecordingLlm::new(vec![]);
    let tracker = SlotBoundaryTracker::new(0);

    let c1 = boundary_conv("tnt_1", "usr_1", "conv_a", TaintState::Clean, 0);
    assert!(tracker.ensure_boundary(&c1, &llm).unwrap());
    assert_eq!(llm.erase_calls(), vec![0]);

    // Same conversation -> no erase
    assert!(!tracker.ensure_boundary(&c1, &llm).unwrap());
    assert_eq!(llm.erase_calls(), vec![0]);

    // Different conversation, same tenant/user/taint/fork_epoch -> must erase
    let c2 = boundary_conv("tnt_1", "usr_1", "conv_b", TaintState::Clean, 0);
    assert!(tracker.ensure_boundary(&c2, &llm).unwrap());
    assert_eq!(llm.erase_calls(), vec![0, 0]);
}

#[test]
fn route_propagates_hard_llm_port_failure_immediately_without_retrying() {
    let clock = FakeClock::new(1_765_000_007_000);
    let llm = RecordingLlm::new(vec![
        Err(DomainError::PortFailure("backend unavailable".to_owned())),
        Ok(r#"{"route":"FAST_CHAT","confidence_bps":9500,"requires_tools":false}"#.to_owned()),
    ]);
    let router = CascadeRouter::new(&clock, &llm, 0, test_nonce_provider());
    let clean = boundary("tnt_1", "usr_1", TaintState::Clean, 0);

    let err = router
        .route(&req(clean, "resumen rapido", "es", vec![], 0))
        .unwrap_err();
    assert!(matches!(err, DomainError::PortFailure(ref msg) if msg == "backend unavailable"));
    assert_eq!(llm.complete_calls().len(), 1);
}

#[test]
fn allocate_turn_breaks_on_oversized_rag_chunk_exceeding_max_tokens() {
    let b4 = ContextBudget::new(ContextWindowProfile::Ctx4096);

    let first_oversized = b4
        .allocate_turn(&TurnBudgetRequest {
            system_and_tools_tokens: 100,
            rag_chunk_tokens: vec![257, 100],
            history_turn_tokens: vec![],
            query_tokens: 50,
        })
        .unwrap();
    assert_eq!(first_oversized.rag_chunks_included, 0);
    assert_eq!(first_oversized.rag_tokens_used, 0);

    let second_oversized = b4
        .allocate_turn(&TurnBudgetRequest {
            system_and_tools_tokens: 100,
            rag_chunk_tokens: vec![120, 257, 80],
            history_turn_tokens: vec![],
            query_tokens: 50,
        })
        .unwrap();
    assert_eq!(second_oversized.rag_chunks_included, 1);
    assert_eq!(second_oversized.rag_tokens_used, 120);
}

#[test]
fn estimate_tokens_weights_dense_json_and_code_higher_than_prose() {
    let json_text = r#"{"route":"MCP_AGENT","confidence_bps":9500,"requires_tools":true,"items":[1,2,3,4,5],"meta":{"a":"b","c":42}}"#;
    let prose_same_len = "a".repeat(json_text.len());
    assert_eq!(json_text.len(), prose_same_len.len());

    let prose_est = estimate_tokens(&prose_same_len);
    let json_est = estimate_tokens(json_text);
    assert_eq!(prose_est, prose_same_len.len().div_ceil(4) as u32);
    assert!(
        json_est > prose_est,
        "expected json_est ({json_est}) > prose_est ({prose_est})"
    );
    // ~1.5-2.8 bytes/token range for dense JSON
    let ratio_x10 = (json_text.len() * 10) / (json_est as usize);
    assert!(
        (10..=28).contains(&ratio_x10),
        "unexpected json bytes/token ratio {ratio_x10}/10 (len={}, est={json_est})",
        json_text.len()
    );

    let code_text = "fn foo(x: u32, y: u32) -> Result<u32, Error> { let z = x + y * 2; if z > 100 { return Ok(z); } Err(Error::Bad) }";
    let code_prose = "a".repeat(code_text.len());
    assert!(estimate_tokens(code_text) > estimate_tokens(&code_prose));
}
