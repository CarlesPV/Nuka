//! Deterministic token context budget allocation for Nuka v5.4.0.
//! Uses exact integer token counts (zero floats) and enforces fail-closed limits
//! for `-c 4096` (8 GB VRAM floor) and `-c 8192` profiles.

use nuka_domain::DomainError;
use serde::{Deserialize, Serialize};

/// Supported resident LLM context window profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ContextWindowProfile {
    Ctx4096,
    Ctx8192,
}

impl ContextWindowProfile {
    /// Returns the exact immutable token budget limits for this profile.
    pub const fn limits(self) -> ContextWindowLimits {
        match self {
            Self::Ctx4096 => ContextWindowLimits {
                total_tokens: 4096,
                system_and_tools_max: 650,
                rag_max: 1024,
                rag_top_k_inject_max: 4,
                rag_chunk_max_tokens: 256,
                history_max: 1100,
                query_max: 384,
                output_and_reasoning_max: 938,
                compaction_trigger_tokens: 3072,
                vlm_image_max_tokens: 768,
                vlm_history_max: 512,
            },
            Self::Ctx8192 => ContextWindowLimits {
                total_tokens: 8192,
                system_and_tools_max: 900,
                rag_max: 2048,
                rag_top_k_inject_max: 8,
                rag_chunk_max_tokens: 256,
                history_max: 2800,
                query_max: 512,
                output_and_reasoning_max: 1932,
                compaction_trigger_tokens: 6144,
                vlm_image_max_tokens: 1024,
                vlm_history_max: 1024,
            },
        }
    }

    /// Parses an integer context window size into a supported profile (fail-closed).
    pub fn from_ctx_size(ctx_size: u32) -> Result<Self, DomainError> {
        match ctx_size {
            4096 => Ok(Self::Ctx4096),
            8192 => Ok(Self::Ctx8192),
            other => Err(DomainError::PolicyViolation(format!(
                "unsupported context window size: {other} (expected 4096 or 8192)"
            ))),
        }
    }
}

/// Exact token ceilings for each prompt section within a context profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextWindowLimits {
    pub total_tokens: u32,
    pub system_and_tools_max: u32,
    pub rag_max: u32,
    pub rag_top_k_inject_max: u32,
    pub rag_chunk_max_tokens: u32,
    pub history_max: u32,
    pub query_max: u32,
    pub output_and_reasoning_max: u32,
    pub compaction_trigger_tokens: u32,
    pub vlm_image_max_tokens: u32,
    pub vlm_history_max: u32,
}

fn is_dense_token_byte(b: u8) -> bool {
    b.is_ascii_digit()
        || matches!(
            b,
            b'{' | b'}'
                | b'['
                | b']'
                | b':'
                | b'"'
                | b','
                | b';'
                | b'='
                | b'<'
                | b'>'
                | b'/'
                | b'\\'
        )
}

/// Deterministic, monotonic, conservative integer token estimator.
/// Returns 0 for empty or whitespace-only text. Keeps `ceil(bytes / 4)` for normal ES/EN prose
/// and smoothly increases weight for dense JSON/code/digit syntax (up to ~1.0-2.8 bytes/token).
pub fn estimate_tokens(text: &str) -> u32 {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return 0;
    }
    let bytes = trimmed.as_bytes();
    let n = bytes.len();
    let dense = bytes.iter().filter(|&&b| is_dense_token_byte(b)).count();
    let base = n.div_ceil(4);
    let dense_weighted = n.saturating_add(dense.saturating_mul(7)).div_ceil(8);
    u32::try_from(base.max(dense_weighted)).unwrap_or(u32::MAX)
}

/// Pluggable token counter port for context budget enforcement.
/// Defaults to [`HeuristicTokenCounter`] in pure unit tests and can be backed by
/// exact `llama-server /tokenize` counts in online adapters.
pub trait TokenCounter: Send + Sync {
    fn count_tokens(&self, text: &str) -> u32;
}

/// Default conservative, deterministic, zero-I/O token counter delegating to [`estimate_tokens`].
#[derive(Debug, Clone, Copy, Default)]
pub struct HeuristicTokenCounter;

impl TokenCounter for HeuristicTokenCounter {
    fn count_tokens(&self, text: &str) -> u32 {
        estimate_tokens(text)
    }
}

/// Token counts requested for a standard text/tool turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnBudgetRequest {
    pub system_and_tools_tokens: u32,
    pub rag_chunk_tokens: Vec<u32>,
    pub history_turn_tokens: Vec<u32>,
    pub query_tokens: u32,
}

/// Resulting token allocation for a standard text/tool turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnBudgetAllocation {
    pub profile: ContextWindowProfile,
    pub system_and_tools_used: u32,
    pub rag_chunks_included: u32,
    pub rag_tokens_used: u32,
    pub history_turns_included: u32,
    pub history_tokens_used: u32,
    pub query_used: u32,
    pub output_reserved: u32,
    pub total_reserved: u32,
    pub needs_compaction: bool,
}

/// Token counts requested for an isolated VLM turn (`tools = []`, `RAG = 0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlmBudgetRequest {
    pub system_tokens: u32,
    pub image_tokens: u32,
    pub history_turn_tokens: Vec<u32>,
    pub query_tokens: u32,
    pub tools_requested: bool,
    pub rag_chunks_requested: u32,
}

/// Resulting token allocation for an isolated VLM turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlmBudgetAllocation {
    pub profile: ContextWindowProfile,
    pub system_used: u32,
    pub image_tokens: u32,
    pub history_turns_included: u32,
    pub history_tokens_used: u32,
    pub query_used: u32,
    pub output_reserved: u32,
    pub total_reserved: u32,
    pub needs_compaction: bool,
}

/// Deterministic context window allocator enforcing section caps and compaction thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextBudget {
    profile: ContextWindowProfile,
    limits: ContextWindowLimits,
}

impl ContextBudget {
    /// Creates a new budget allocator for the given window profile.
    pub const fn new(profile: ContextWindowProfile) -> Self {
        Self {
            profile,
            limits: profile.limits(),
        }
    }

    /// Returns the active context window profile.
    pub const fn profile(&self) -> ContextWindowProfile {
        self.profile
    }

    /// Returns the immutable limits for this budget.
    pub const fn limits(&self) -> ContextWindowLimits {
        self.limits
    }

    /// Allocates tokens for a standard turn.
    /// Fails closed if `system_and_tools_tokens` or `query_tokens` exceeds its profile cap.
    /// Clamps RAG chunks to `rag_top_k_inject_max` and `rag_max`, and drops oldest history first.
    pub fn allocate_turn(
        &self,
        req: &TurnBudgetRequest,
    ) -> Result<TurnBudgetAllocation, DomainError> {
        if req.system_and_tools_tokens > self.limits.system_and_tools_max {
            return Err(DomainError::PolicyViolation(format!(
                "system_and_tools_tokens {} exceeds cap {}",
                req.system_and_tools_tokens, self.limits.system_and_tools_max
            )));
        }
        if req.query_tokens > self.limits.query_max {
            return Err(DomainError::PolicyViolation(format!(
                "query_tokens {} exceeds cap {}",
                req.query_tokens, self.limits.query_max
            )));
        }

        let mut rag_chunks_included: u32 = 0;
        let mut rag_tokens_used: u32 = 0;
        for &chunk_tokens in req
            .rag_chunk_tokens
            .iter()
            .take(self.limits.rag_top_k_inject_max as usize)
        {
            if chunk_tokens > self.limits.rag_chunk_max_tokens {
                break;
            }
            let Some(next) = rag_tokens_used.checked_add(chunk_tokens) else {
                break;
            };
            if next > self.limits.rag_max {
                break;
            }
            rag_tokens_used = next;
            rag_chunks_included = rag_chunks_included.saturating_add(1);
        }

        let (history_turns_included, history_tokens_used) =
            take_newest_history(&req.history_turn_tokens, self.limits.history_max);

        let input_used = req
            .system_and_tools_tokens
            .saturating_add(rag_tokens_used)
            .saturating_add(history_tokens_used)
            .saturating_add(req.query_tokens);
        let output_reserved = self.limits.output_and_reasoning_max;
        let total_reserved = input_used.saturating_add(output_reserved);
        let needs_compaction = input_used > self.limits.compaction_trigger_tokens;

        Ok(TurnBudgetAllocation {
            profile: self.profile,
            system_and_tools_used: req.system_and_tools_tokens,
            rag_chunks_included,
            rag_tokens_used,
            history_turns_included,
            history_tokens_used,
            query_used: req.query_tokens,
            output_reserved,
            total_reserved,
            needs_compaction,
        })
    }

    /// Allocates tokens for an isolated VLM turn.
    /// Fails closed if tools or RAG are requested, or if system/image/query exceeds caps.
    pub fn allocate_vlm_turn(
        &self,
        req: &VlmBudgetRequest,
    ) -> Result<VlmBudgetAllocation, DomainError> {
        if req.tools_requested {
            return Err(DomainError::PolicyViolation(
                "VLM turn forbids tools (tools must be empty)".to_owned(),
            ));
        }
        if req.rag_chunks_requested > 0 {
            return Err(DomainError::PolicyViolation(
                "VLM turn forbids RAG injection (RAG chunks must be 0)".to_owned(),
            ));
        }
        if req.system_tokens > self.limits.system_and_tools_max {
            return Err(DomainError::PolicyViolation(format!(
                "VLM system_tokens {} exceeds cap {}",
                req.system_tokens, self.limits.system_and_tools_max
            )));
        }
        if req.image_tokens > self.limits.vlm_image_max_tokens {
            return Err(DomainError::PolicyViolation(format!(
                "VLM image_tokens {} exceeds cap {}",
                req.image_tokens, self.limits.vlm_image_max_tokens
            )));
        }
        if req.query_tokens > self.limits.query_max {
            return Err(DomainError::PolicyViolation(format!(
                "VLM query_tokens {} exceeds cap {}",
                req.query_tokens, self.limits.query_max
            )));
        }

        let output_reserved = self.limits.output_and_reasoning_max;
        let fixed_tokens = req
            .system_tokens
            .saturating_add(req.image_tokens)
            .saturating_add(req.query_tokens)
            .saturating_add(output_reserved);
        if fixed_tokens > self.limits.total_tokens {
            return Err(DomainError::PolicyViolation(format!(
                "VLM fixed tokens {fixed_tokens} exceeds total window {}",
                self.limits.total_tokens
            )));
        }

        let history_cap = self
            .limits
            .vlm_history_max
            .min(self.limits.total_tokens.saturating_sub(fixed_tokens));
        let (history_turns_included, history_tokens_used) =
            take_newest_history(&req.history_turn_tokens, history_cap);

        let input_used = req
            .system_tokens
            .saturating_add(req.image_tokens)
            .saturating_add(history_tokens_used)
            .saturating_add(req.query_tokens);
        let total_reserved = input_used.saturating_add(output_reserved);
        let needs_compaction = input_used > self.limits.compaction_trigger_tokens;

        Ok(VlmBudgetAllocation {
            profile: self.profile,
            system_used: req.system_tokens,
            image_tokens: req.image_tokens,
            history_turns_included,
            history_tokens_used,
            query_used: req.query_tokens,
            output_reserved,
            total_reserved,
            needs_compaction,
        })
    }
}

fn take_newest_history(turns: &[u32], cap: u32) -> (u32, u32) {
    let mut included: u32 = 0;
    let mut used: u32 = 0;
    for &turn_tokens in turns.iter().rev() {
        let Some(next) = used.checked_add(turn_tokens) else {
            break;
        };
        if next > cap {
            break;
        }
        used = next;
        included = included.saturating_add(1);
    }
    (included, used)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accessors_and_vlm_rejections_fail_closed() {
        let budget = ContextBudget::new(ContextWindowProfile::Ctx4096);
        assert_eq!(budget.profile(), ContextWindowProfile::Ctx4096);
        assert_eq!(budget.limits().total_tokens, 4096);

        assert!(
            budget
                .allocate_vlm_turn(&VlmBudgetRequest {
                    system_tokens: 651,
                    image_tokens: 256,
                    history_turn_tokens: vec![],
                    query_tokens: 10,
                    tools_requested: false,
                    rag_chunks_requested: 0,
                })
                .is_err()
        );
        assert!(
            budget
                .allocate_vlm_turn(&VlmBudgetRequest {
                    system_tokens: 100,
                    image_tokens: 256,
                    history_turn_tokens: vec![],
                    query_tokens: 385,
                    tools_requested: false,
                    rag_chunks_requested: 0,
                })
                .is_err()
        );

        let ovf = budget
            .allocate_turn(&TurnBudgetRequest {
                system_and_tools_tokens: 100,
                rag_chunk_tokens: vec![u32::MAX, 1],
                history_turn_tokens: vec![u32::MAX, 1],
                query_tokens: 10,
            })
            .unwrap();
        assert_eq!(ovf.rag_chunks_included, 0);
        // History iterates newest-first: keeps `1`, then breaks on checked_add overflow for u32::MAX.
        assert_eq!(ovf.history_turns_included, 1);
        assert_eq!(ovf.history_tokens_used, 1);
    }
}
