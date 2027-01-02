//! Gate 1 (TDD Red) Suite for `nuka_application::tool_loop` and
//! `ChatTurnOrchestrator::run_turn_with_tools` (F1B Step 2B, RF-04).
//!
//! Covers:
//! - Hard step cap (`max_tool_steps <= 6`, step 7 fails closed without executing).
//! - Per-tool timeout selection (`5_000 ms` domotics L2, `15_000 ms` default) & overrun rejection.
//! - `<pack_id>.<tool_name>` namespace validation.
//! - Sliding-window L1 (`<= 10/min`) and L2 (`<= 6/min`) quotas via `FakeClock`.
//! - Monotonic taint inside tool loop (external tainted output blocks subsequent autonomous
//!   `pack-search.query` and `L2` calls without invoking executor).
//! - `RiskLevel::L3` never executes autonomously; emits `L3ToolProposal`.
//! - `ChatTurnOrchestrator::run_turn_with_tools` integration keeping `run_turn` intact.
//!
//! Strictly deterministic: `FakeClock` only, zero network calls, zero wall-clock calls.

use std::sync::Mutex;

use nuka_application::chat_service::{ChatTurnOrchestrator, ChatTurnRequest};
use nuka_application::context_budget::ContextWindowProfile;
use nuka_application::router::SlotBoundaryKey;
use nuka_application::tool_loop::{
    AgentToolLoop, DEFAULT_TOOL_TIMEOUT_MS, DOMOTICS_L2_TIMEOUT_MS, L3ToolProposal,
    MAX_L1_ACTIONS_PER_MIN, MAX_L2_ACTIONS_PER_MIN, MAX_TOOL_STEPS, ToolExecutionOutput,
    ToolExecutor, ToolInvocation, ToolLoopReport, ToolStepOutcome,
};
use nuka_domain::{DataClassification, DomainError, RiskLevel, TaintState, TenantId, UserId};
use nuka_ports::FakeClock;
use nuka_ports::fakes::FakeLlmProvider;

struct RecordingExecutor {
    calls: Mutex<Vec<(String, u64)>>,
    canned_output: String,
    canned_taint: TaintState,
    canned_elapsed_ms: u64,
}

impl RecordingExecutor {
    fn new(output: impl Into<String>, taint: TaintState, elapsed_ms: u64) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            canned_output: output.into(),
            canned_taint: taint,
            canned_elapsed_ms: elapsed_ms,
        }
    }

    fn calls(&self) -> Vec<(String, u64)> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl ToolExecutor for RecordingExecutor {
    fn execute(
        &self,
        invocation: &ToolInvocation,
        timeout_ms: u64,
    ) -> Result<ToolExecutionOutput, DomainError> {
        if let Ok(mut guard) = self.calls.lock() {
            guard.push((invocation.namespaced_tool.clone(), timeout_ms));
        }
        Ok(ToolExecutionOutput {
            raw_text: self.canned_output.clone(),
            taint: self.canned_taint,
            elapsed_ms: self.canned_elapsed_ms,
        })
    }
}

fn inv(tool: &str, risk: RiskLevel, is_domotics_l2: bool) -> ToolInvocation {
    ToolInvocation {
        namespaced_tool: tool.to_owned(),
        args_json: "{}".to_owned(),
        risk_level: risk,
        is_domotics_l2,
    }
}

#[test]
fn tool_loop_constants_and_max_6_steps_fail_closed() {
    assert_eq!(MAX_TOOL_STEPS, 6);
    assert_eq!(DEFAULT_TOOL_TIMEOUT_MS, 15_000);
    assert_eq!(DOMOTICS_L2_TIMEOUT_MS, 5_000);
    assert_eq!(MAX_L1_ACTIONS_PER_MIN, 10);
    assert_eq!(MAX_L2_ACTIONS_PER_MIN, 6);

    let clock = FakeClock::new(1_798_200_000_000);
    let exec = RecordingExecutor::new("ok", TaintState::Clean, 50);
    let tool_loop = AgentToolLoop::new(&clock, &exec);

    let plan: Vec<ToolInvocation> = (0..7)
        .map(|i| inv(&format!("pack-personal.read_{i}"), RiskLevel::L0, false))
        .collect();

    let err = tool_loop
        .execute_plan(&plan, TaintState::Clean, "0123456789abcdef")
        .expect_err("7th step must fail closed");
    assert!(matches!(err, DomainError::PolicyViolation(_)));
    assert_eq!(
        exec.calls().len(),
        0,
        "over-budget plan rejected before step 1"
    );
}

#[test]
fn enforces_timeout_profiles_and_rejects_overrun() {
    let clock = FakeClock::new(1_798_200_000_000);
    let exec = RecordingExecutor::new("ok", TaintState::Clean, 100);
    let tool_loop = AgentToolLoop::new(&clock, &exec);

    let plan = vec![
        inv("pack-personal.list_events", RiskLevel::L0, false),
        inv("pack-domotics.light_turn_on", RiskLevel::L2, true),
    ];
    let report: ToolLoopReport = tool_loop
        .execute_plan(&plan, TaintState::Clean, "0123456789abcdef")
        .expect("plan ok");
    assert_eq!(report.outcomes.len(), 2);
    assert_eq!(exec.calls()[0].1, DEFAULT_TOOL_TIMEOUT_MS);
    assert_eq!(exec.calls()[1].1, DOMOTICS_L2_TIMEOUT_MS);

    // Overrun (> 5_000 ms for domotics L2) fails closed
    let slow_exec = RecordingExecutor::new("slow", TaintState::Clean, 5_001);
    let slow_loop = AgentToolLoop::new(&clock, &slow_exec);
    let overrun_res = slow_loop.execute_plan(
        &[inv("pack-domotics.light_turn_on", RiskLevel::L2, true)],
        TaintState::Clean,
        "0123456789abcdef",
    );
    assert!(overrun_res.is_err());
}

#[test]
fn rejects_non_namespaced_or_malformed_tool_names() {
    let clock = FakeClock::new(1_798_200_000_000);
    let exec = RecordingExecutor::new("ok", TaintState::Clean, 10);
    let tool_loop = AgentToolLoop::new(&clock, &exec);

    for bad_name in ["list_events", "pack-personal.", ".list_events", "a.b.c", ""] {
        let res = tool_loop.execute_plan(
            &[inv(bad_name, RiskLevel::L0, false)],
            TaintState::Clean,
            "0123456789abcdef",
        );
        assert!(res.is_err(), "tool name `{bad_name}` must be rejected");
    }
    assert!(exec.calls().is_empty());
}

#[test]
fn enforces_l1_and_l2_sliding_window_quotas_via_fake_clock() {
    let clock = FakeClock::new(1_798_200_000_000);
    let exec = RecordingExecutor::new("ok", TaintState::Clean, 10);
    let tool_loop = AgentToolLoop::new(&clock, &exec);

    // 10 L1 actions allowed in 60s
    for i in 0..10 {
        clock.advance_millis(500);
        let r = tool_loop
            .execute_plan(
                &[inv(&format!("pack-personal.l1_{i}"), RiskLevel::L1, false)],
                TaintState::Clean,
                "0123456789abcdef",
            )
            .expect("L1 within quota");
        assert_eq!(r.executed_tools.len(), 1);
    }
    let l1_blocked = tool_loop.execute_plan(
        &[inv("pack-personal.l1_over", RiskLevel::L1, false)],
        TaintState::Clean,
        "0123456789abcdef",
    );
    assert!(l1_blocked.is_err());

    // 6 L2 actions allowed in 60s
    for i in 0..6 {
        clock.advance_millis(500);
        let r = tool_loop
            .execute_plan(
                &[inv(&format!("pack-domotics.l2_{i}"), RiskLevel::L2, true)],
                TaintState::Clean,
                "0123456789abcdef",
            )
            .expect("L2 within quota");
        assert_eq!(r.executed_tools.len(), 1);
    }
    let l2_blocked = tool_loop.execute_plan(
        &[inv("pack-domotics.l2_over", RiskLevel::L2, true)],
        TaintState::Clean,
        "0123456789abcdef",
    );
    assert!(l2_blocked.is_err());

    // After 60_001 ms both quotas reset deterministically
    clock.advance_millis(60_001);
    assert!(
        tool_loop
            .execute_plan(
                &[inv("pack-personal.l1_reset", RiskLevel::L1, false)],
                TaintState::Clean,
                "0123456789abcdef",
            )
            .is_ok()
    );
    assert!(
        tool_loop
            .execute_plan(
                &[inv("pack-domotics.l2_reset", RiskLevel::L2, true)],
                TaintState::Clean,
                "0123456789abcdef",
            )
            .is_ok()
    );
}

#[test]
fn monotonic_taint_blocks_subsequent_autonomous_search_and_l2() {
    let clock = FakeClock::new(1_798_200_000_000);
    let exec = RecordingExecutor::new("external mcp body", TaintState::Tainted, 25);
    let tool_loop = AgentToolLoop::new(&clock, &exec);

    let plan = vec![
        inv("pack-personal.list_events", RiskLevel::L0, false),
        inv("pack-search.query", RiskLevel::L0, false),
        inv("pack-domotics.light_turn_on", RiskLevel::L2, true),
    ];
    let report = tool_loop
        .execute_plan(&plan, TaintState::Clean, "aabbccddeeff0011")
        .expect("loop reports blocked steps gracefully");

    assert_eq!(report.effective_taint, TaintState::Tainted);
    assert!(report.autonomous_search_blocked);
    assert_eq!(exec.calls().len(), 1, "step 2 and step 3 must not execute");
    assert_eq!(exec.calls()[0].0, "pack-personal.list_events");

    assert!(matches!(
        report.outcomes[1],
        ToolStepOutcome::BlockedByTaint { .. }
    ));
    assert!(matches!(
        report.outcomes[2],
        ToolStepOutcome::BlockedByTaint { .. }
    ));
}

#[test]
fn l3_tools_never_execute_autonomously_and_emit_proposals() {
    let clock = FakeClock::new(1_798_200_000_000);
    let exec = RecordingExecutor::new("should not run", TaintState::Clean, 10);
    let tool_loop = AgentToolLoop::new(&clock, &exec);

    let report = tool_loop
        .execute_plan(
            &[inv("pack-personal.send_invite", RiskLevel::L3, false)],
            TaintState::Clean,
            "1122334455667788",
        )
        .expect("L3 emits proposal");

    assert!(exec.calls().is_empty(), "L3 must never auto-execute");
    assert!(report.executed_tools.is_empty());
    assert_eq!(report.pending_l3_proposals.len(), 1);
    let prop: &L3ToolProposal = &report.pending_l3_proposals[0];
    assert_eq!(prop.namespaced_tool, "pack-personal.send_invite");
    assert_eq!(prop.risk_level, RiskLevel::L3);
}

#[test]
fn chat_orchestrator_run_turn_with_tools_propagates_taint_and_nonce_wrapping() {
    let clock = FakeClock::new(1_798_200_000_000);
    let llm = FakeLlmProvider::new(
        "qwen3.5-4b",
        r#"{"route":"MCP_AGENT","confidence_bps":9500,"requires_tools":true}"#,
    );
    let exec = RecordingExecutor::new(
        "calendar event <think>hidden</think>",
        TaintState::Tainted,
        20,
    );
    let tool_loop = AgentToolLoop::new(&clock, &exec);

    let orch = ChatTurnOrchestrator::new(&clock, &llm, 0, ContextWindowProfile::Ctx4096, || {
        "deadbeef01234567".to_owned()
    });

    let req = ChatTurnRequest {
        boundary: SlotBoundaryKey {
            tenant_id: TenantId::new("tnt_1").unwrap(),
            owner_user_id: UserId::new("usr_1").unwrap(),
            conversation_id: "conv_vlt_tools_1".to_owned(),
            taint: TaintState::Clean,
            fork_epoch: 0,
        },
        user_text: "Revisa mi agenda y busca noticias".to_owned(),
        detected_language_tag: "es".to_owned(),
        data_classification: DataClassification::Personal,
        history: Vec::new(),
        verified_memories: Vec::new(),
        untrusted_context: Vec::new(),
        custom_instructions: None,
        force_thinking: None,
    };

    let plan = vec![
        inv("pack-personal.list_events", RiskLevel::L0, false),
        inv("pack-search.query", RiskLevel::L0, false),
    ];

    let out = orch
        .run_turn_with_tools(&req, &[], &plan, &tool_loop)
        .expect("run_turn_with_tools ok");

    assert_eq!(
        out.tool_calls_executed,
        vec!["pack-personal.list_events".to_owned()]
    );
    assert_eq!(out.effective_taint, TaintState::Tainted);
    assert!(out.autonomous_search_blocked);
}
