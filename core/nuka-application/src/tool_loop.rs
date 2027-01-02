//! Pure deterministic agent tool loop orchestrator (F1B Step 2B, RF-04).
//!
//! Enforces:
//! - Hard step cap (`MAX_TOOL_STEPS = 6`), failing closed before executing step 1.
//! - Strict `<pack_id>.<tool_name>` namespace validation across all planned invocations.
//! - Per-tool timeout profiles (`5_000 ms` domotics L2, `15_000 ms` default) and overrun rejection.
//! - Deterministic 60_000 ms sliding-window L1 (`<= 10/min`) and L2 (`<= 6/min`) quotas via `Clock`.
//! - Monotonic taint propagation: tainted context blocks subsequent autonomous `search.query`
//!   and `RiskLevel::L2` actions without invoking the executor.
//! - `RiskLevel::L3` tools never execute autonomously and emit [`L3ToolProposal`].
//! - Barrier 1 per-turn nonce wrapping of all executed tool outputs.

use std::collections::VecDeque;
use std::sync::Mutex;

use nuka_domain::barrier1::wrap_untrusted_with_nonce;
use nuka_domain::{DomainError, RiskLevel, TaintState};
use nuka_ports::Clock;
use serde::{Deserialize, Serialize};

/// Hard cap on tool calls allowed in a single agent turn.
pub const MAX_TOOL_STEPS: usize = 6;

/// Default tool execution timeout in milliseconds.
pub const DEFAULT_TOOL_TIMEOUT_MS: u64 = 15_000;

/// Stricter execution timeout for L2 domotics actions in milliseconds.
pub const DOMOTICS_L2_TIMEOUT_MS: u64 = 5_000;

/// Maximum L1 actions allowed per 60-second sliding window.
pub const MAX_L1_ACTIONS_PER_MIN: usize = 10;

/// Maximum L2 actions allowed per 60-second sliding window.
pub const MAX_L2_ACTIONS_PER_MIN: usize = 6;

/// Sliding window duration for rate quotas.
const SLIDING_WINDOW_MS: i64 = 60_000;

/// Planned invocation submitted to [`AgentToolLoop::execute_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolInvocation {
    pub namespaced_tool: String,
    pub args_json: String,
    pub risk_level: RiskLevel,
    pub is_domotics_l2: bool,
}

/// Raw result returned by a [`ToolExecutor`] implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolExecutionOutput {
    pub raw_text: String,
    pub taint: TaintState,
    pub elapsed_ms: u64,
}

/// Port trait implemented by adapters dispatching namespaced pack/MCP tools.
pub trait ToolExecutor: Send + Sync {
    fn execute(
        &self,
        invocation: &ToolInvocation,
        timeout_ms: u64,
    ) -> Result<ToolExecutionOutput, DomainError>;
}

/// Pending L3 proposal emitted instead of autonomous execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L3ToolProposal {
    pub namespaced_tool: String,
    pub args_json: String,
    pub risk_level: RiskLevel,
    pub is_tainted: bool,
}

/// Per-step outcome recorded by [`AgentToolLoop::execute_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolStepOutcome {
    Executed {
        tool: String,
        wrapped_output: String,
        taint_after: TaintState,
    },
    RequiresL3Approval(L3ToolProposal),
    BlockedByTaint {
        tool: String,
        reason: String,
    },
}

/// Aggregated report returned by [`AgentToolLoop::execute_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolLoopReport {
    pub outcomes: Vec<ToolStepOutcome>,
    pub executed_tools: Vec<String>,
    pub wrapped_outputs: Vec<String>,
    pub pending_l3_proposals: Vec<L3ToolProposal>,
    pub effective_taint: TaintState,
    pub autonomous_search_blocked: bool,
}

/// Validates a strictly namespaced `<pack_id>.<tool_name>` identifier.
pub fn validate_namespaced_tool(namespaced: &str) -> Result<(&str, &str), DomainError> {
    let mut parts = namespaced.split('.');
    let (Some(pack), Some(tool), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(DomainError::PolicyViolation(format!(
            "tool name `{namespaced}` must match `<pack_id>.<tool_name>`"
        )));
    };
    if !is_valid_segment(pack) || !is_valid_segment(tool) {
        return Err(DomainError::PolicyViolation(format!(
            "tool name `{namespaced}` contains invalid characters or empty segment"
        )));
    }
    Ok((pack, tool))
}

fn is_valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn is_search_tool(namespaced_tool: &str) -> bool {
    namespaced_tool.starts_with("pack-search.") || namespaced_tool == "search.query"
}

fn validate_nonce_hex(nonce_hex: &str) -> Result<(), DomainError> {
    if nonce_hex.len() < 16 || !nonce_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DomainError::PolicyViolation(
            "nonce_hex must be at least 16 hexadecimal characters (>= 64 bits)".to_owned(),
        ));
    }
    Ok(())
}

/// Pure, deterministic orchestrator for bounded multi-step tool execution.
pub struct AgentToolLoop<'a> {
    clock: &'a dyn Clock,
    executor: &'a dyn ToolExecutor,
    l1_timestamps_ms: Mutex<VecDeque<i64>>,
    l2_timestamps_ms: Mutex<VecDeque<i64>>,
}

impl<'a> AgentToolLoop<'a> {
    pub fn new(clock: &'a dyn Clock, executor: &'a dyn ToolExecutor) -> Self {
        Self {
            clock,
            executor,
            l1_timestamps_ms: Mutex::new(VecDeque::new()),
            l2_timestamps_ms: Mutex::new(VecDeque::new()),
        }
    }

    fn enforce_window(
        queue: &Mutex<VecDeque<i64>>,
        now_ms: i64,
        max_per_min: usize,
        label: &str,
    ) -> Result<(), DomainError> {
        let mut guard = queue
            .lock()
            .map_err(|_| DomainError::PortFailure(format!("{label} quota mutex poisoned")))?;
        while let Some(&oldest) = guard.front() {
            if now_ms.saturating_sub(oldest) >= SLIDING_WINDOW_MS {
                guard.pop_front();
            } else {
                break;
            }
        }
        if guard.len() >= max_per_min {
            return Err(DomainError::PolicyViolation(format!(
                "{label} sliding-window quota exceeded ({}/{max_per_min} per 60s)",
                guard.len()
            )));
        }
        guard.push_back(now_ms);
        Ok(())
    }

    /// Executes a validated tool plan with strict upfront step/namespace checks,
    /// deterministic L1/L2 quotas, monotonic taint gating, L3 deferral, and Barrier 1 wrapping.
    pub fn execute_plan(
        &self,
        plan: &[ToolInvocation],
        initial_taint: TaintState,
        nonce_hex: &str,
    ) -> Result<ToolLoopReport, DomainError> {
        if plan.len() > MAX_TOOL_STEPS {
            return Err(DomainError::PolicyViolation(format!(
                "tool plan length {} exceeds MAX_TOOL_STEPS ({MAX_TOOL_STEPS})",
                plan.len()
            )));
        }
        validate_nonce_hex(nonce_hex)?;
        for inv in plan {
            let _ = validate_namespaced_tool(&inv.namespaced_tool)?;
        }

        let mut current_taint = initial_taint;
        let mut outcomes = Vec::with_capacity(plan.len());
        let mut executed_tools = Vec::new();
        let mut wrapped_outputs = Vec::new();
        let mut pending_l3_proposals = Vec::new();
        let mut autonomous_search_blocked = false;

        for inv in plan {
            // L3 actions NEVER execute autonomously.
            if inv.risk_level == RiskLevel::L3 {
                let proposal = L3ToolProposal {
                    namespaced_tool: inv.namespaced_tool.clone(),
                    args_json: inv.args_json.clone(),
                    risk_level: RiskLevel::L3,
                    is_tainted: current_taint.is_tainted(),
                };
                pending_l3_proposals.push(proposal.clone());
                outcomes.push(ToolStepOutcome::RequiresL3Approval(proposal));
                continue;
            }

            // Monotonic taint blocks autonomous search and L2 actions.
            let is_search = is_search_tool(&inv.namespaced_tool);
            if current_taint.is_tainted()
                && (is_search || inv.risk_level == RiskLevel::L2 || inv.is_domotics_l2)
            {
                if is_search {
                    autonomous_search_blocked = true;
                }
                let reason = if is_search {
                    "autonomous search blocked in tainted context".to_owned()
                } else {
                    "L2 action blocked in tainted context".to_owned()
                };
                outcomes.push(ToolStepOutcome::BlockedByTaint {
                    tool: inv.namespaced_tool.clone(),
                    reason,
                });
                continue;
            }

            // Deterministic L1/L2 rate quotas via injected Clock.
            // Check L2 / is_domotics_l2 BEFORE L1 so domotics L2 always hits the stricter 6/min cap.
            let now_ms = self.clock.now_unix_millis();
            if inv.risk_level == RiskLevel::L2 || inv.is_domotics_l2 {
                Self::enforce_window(&self.l2_timestamps_ms, now_ms, MAX_L2_ACTIONS_PER_MIN, "L2")?;
            } else if inv.risk_level == RiskLevel::L1 {
                Self::enforce_window(&self.l1_timestamps_ms, now_ms, MAX_L1_ACTIONS_PER_MIN, "L1")?;
            }

            let timeout_ms = if inv.is_domotics_l2 {
                DOMOTICS_L2_TIMEOUT_MS
            } else {
                DEFAULT_TOOL_TIMEOUT_MS
            };
            let output = self.executor.execute(inv, timeout_ms)?;
            if output.elapsed_ms > timeout_ms {
                return Err(DomainError::PortFailure(format!(
                    "tool `{}` exceeded timeout ({} ms > {timeout_ms} ms)",
                    inv.namespaced_tool, output.elapsed_ms
                )));
            }

            current_taint = current_taint.join(output.taint);
            let wrapped = wrap_untrusted_with_nonce(&output.raw_text, nonce_hex)?;
            executed_tools.push(inv.namespaced_tool.clone());
            wrapped_outputs.push(wrapped.clone());
            outcomes.push(ToolStepOutcome::Executed {
                tool: inv.namespaced_tool.clone(),
                wrapped_output: wrapped,
                taint_after: current_taint,
            });
        }

        Ok(ToolLoopReport {
            outcomes,
            executed_tools,
            wrapped_outputs,
            pending_l3_proposals,
            effective_taint: current_taint,
            autonomous_search_blocked,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuka_ports::FakeClock;

    struct DummyExec {
        output: &'static str,
        taint: TaintState,
        elapsed_ms: u64,
    }

    impl ToolExecutor for DummyExec {
        fn execute(
            &self,
            _invocation: &ToolInvocation,
            _timeout_ms: u64,
        ) -> Result<ToolExecutionOutput, DomainError> {
            Ok(ToolExecutionOutput {
                raw_text: self.output.to_owned(),
                taint: self.taint,
                elapsed_ms: self.elapsed_ms,
            })
        }
    }

    #[test]
    fn validates_namespace_and_nonce_fail_closed() {
        assert_eq!(
            validate_namespaced_tool("pack-personal.list_events").unwrap(),
            ("pack-personal", "list_events")
        );
        for bad in [
            "Uppercase.tool",
            "pack.tool!",
            "a.b.c",
            "pack.",
            ".tool",
            "plain",
        ] {
            assert!(
                validate_namespaced_tool(bad).is_err(),
                "expected err for {bad}"
            );
        }

        let clock = FakeClock::new(1_000);
        let exec = DummyExec {
            output: "ok",
            taint: TaintState::Clean,
            elapsed_ms: 5,
        };
        let loop_runner = AgentToolLoop::new(&clock, &exec);
        assert!(
            loop_runner
                .execute_plan(&[], TaintState::Clean, "short")
                .is_err()
        );
        assert!(
            loop_runner
                .execute_plan(&[], TaintState::Clean, "0123456789abcdef")
                .unwrap()
                .executed_tools
                .is_empty()
        );
    }

    #[test]
    fn default_timeout_overrun_fails_and_l3_tracks_taint() {
        let clock = FakeClock::new(5_000);
        let slow = DummyExec {
            output: "late",
            taint: TaintState::Clean,
            elapsed_ms: DEFAULT_TOOL_TIMEOUT_MS + 1,
        };
        let loop_runner = AgentToolLoop::new(&clock, &slow);
        let inv = ToolInvocation {
            namespaced_tool: "pack-personal.read".to_owned(),
            args_json: "{}".to_owned(),
            risk_level: RiskLevel::L0,
            is_domotics_l2: false,
        };
        assert!(
            loop_runner
                .execute_plan(&[inv], TaintState::Clean, "0123456789abcdef")
                .is_err()
        );

        let l3 = ToolInvocation {
            namespaced_tool: "pack-personal.send_invite".to_owned(),
            args_json: "{}".to_owned(),
            risk_level: RiskLevel::L3,
            is_domotics_l2: false,
        };
        let rep = loop_runner
            .execute_plan(&[l3], TaintState::Tainted, "0123456789abcdef")
            .unwrap();
        assert!(rep.pending_l3_proposals[0].is_tainted);
    }

    #[test]
    fn g3_sec_07_domotics_l2_flag_overrides_l1_quota_and_prefix_blocks_search() {
        let clock = FakeClock::new(10_000);
        let exec = DummyExec {
            output: "ok",
            taint: TaintState::Clean,
            elapsed_ms: 5,
        };
        let loop_runner = AgentToolLoop::new(&clock, &exec);

        // Even if risk_level is L1, is_domotics_l2=true MUST enforce the stricter 6/min L2 cap.
        for i in 0..MAX_L2_ACTIONS_PER_MIN {
            clock.advance_millis(100);
            let inv = ToolInvocation {
                namespaced_tool: format!("pack-domotics.toggle_{i}"),
                args_json: "{}".to_owned(),
                risk_level: RiskLevel::L1,
                is_domotics_l2: true,
            };
            assert!(
                loop_runner
                    .execute_plan(&[inv], TaintState::Clean, "0123456789abcdef")
                    .is_ok()
            );
        }
        let over = ToolInvocation {
            namespaced_tool: "pack-domotics.toggle_over".to_owned(),
            args_json: "{}".to_owned(),
            risk_level: RiskLevel::L1,
            is_domotics_l2: true,
        };
        assert!(
            loop_runner
                .execute_plan(&[over], TaintState::Clean, "0123456789abcdef")
                .is_err()
        );

        // Any future `pack-search.*` tool is blocked in tainted context.
        let future_search = ToolInvocation {
            namespaced_tool: "pack-search.future_web_fetch".to_owned(),
            args_json: "{}".to_owned(),
            risk_level: RiskLevel::L0,
            is_domotics_l2: false,
        };
        let rep = loop_runner
            .execute_plan(&[future_search], TaintState::Tainted, "0123456789abcdef")
            .unwrap();
        assert!(rep.autonomous_search_blocked);
        assert!(rep.executed_tools.is_empty());
        assert!(matches!(
            rep.outcomes[0],
            ToolStepOutcome::BlockedByTaint { .. }
        ));
    }
}
