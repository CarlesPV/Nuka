# Module: `nuka-application` (`core/nuka-application`)

- **Status:** `G4-PASS` (`74` tests, `88.24%` line coverage)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F1B` Step 2B (`tool_loop.rs` `AgentToolLoop` `RF-04` wired into `chat_service.rs`; plus Step 2A `l3_service.rs`, Step 1 `rag_service.rs`, and `F1A` Step 2A chat orchestration)
- **Requirements:** `RF-01, RF-04, RF-05, RF-09, RF-10, RF-13, RF-17, RF-27, RNF-03, RNF-04, RNF-08, RNF-16`
- **ADRs:** `ADR-001`

## Responsibility
Application orchestration layer: `ContextBudget` with `TokenCounter`, `CascadeRouter` L0-L1 (1-retry local auto-escalation `enable_thinking`, `max_tool_steps <= 6`, best-effort `LanguagePack`, `<untrusted_data_<nonce>>` wrapping), and `ChatTurnOrchestrator` (L0 deterministic turns + L1 routed generation + `<think>` stripping + Barrier 3 Markdown sanitization). Depends solely on `nuka-domain` and `nuka-ports`.

## Key Interfaces & Entry Points
- `core/nuka-application/src/lib.rs`: crate root (`#![forbid(unsafe_code)]`), re-exports
- `core/nuka-application/src/context_budget.rs`: `ContextBudget` (`-c 4096` / `-c 8192`), `TokenCounter` trait, `HeuristicTokenCounter` (dense-JSON/code weighting, `rag_chunk_max_tokens`)
- `core/nuka-application/src/router.rs`: L0-L1 `CascadeRouter`, `SlotBoundaryTracker::force_erase_and_reset`, `CascadeRouter::reset_slot_boundary`, required `NonceProvider`, fail-closed `LlmProvider::erase_slot`
- `core/nuka-application/src/chat_service.rs`: `ChatTurnOrchestrator` (L0 deterministic turns, `run_turn_with_tools` w/ L0 short-circuit before tools, L1 routed generation, `<think>` stripping, Barrier 3 `sanitize_markdown_ast`, tainted history nonce-wrapping, `untrusted_context` `ContextBudget` enforcement, `system` history role rejection, `<verified_user_facts>` angle-bracket escaping)
- `core/nuka-application/src/rag_service.rs`: `ChunkingConfig`, `DocumentChunkDraft`, `RrfConfig`, `ConfidenceGatingConfig`, `RagCandidate`, `RetrievedRagChunk`, `RagRetrievalResult`, `chunk_document_deterministic`, `reciprocal_rank_fusion`, `format_citation_label`, `sanitize_citation_component`, `RagRetrievalPipeline`
- `core/nuka-application/src/tool_loop.rs`: `AgentToolLoop` (`RF-04`, `MAX_TOOL_STEPS = 6`, `15s`/`5s` timeouts, `10 L1/min` & `6 L2/min` quotas with L2/domotics ordered before L1, `pack-search.*` prefix, monotonic taint, L3 proposals)
- `core/nuka-application/src/l3_service.rs`: 14-field `nuka-l3-approval-v1\0`, 7-field `nuka-l3-inquiry-v1\0`, 9-field `nuka-l3-reconcile-v1\0`, TTL caps, Barrier 1 on inquiry, RFC 7396/422 validation, Punycode/confusables checks

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`
- Forbidden: adapters, packs, `reqwest`, `ort`, `aws-lc-*`, direct wall-clock calls, `unsafe`

## Invariants Enforced
- `#![forbid(unsafe_code)]`
- All time injected via `nuka_ports::Clock`
- External/untrusted context wrapped in `<untrusted_data_<nonce>>` and taint-monotonic
- Rejects `system` role in history; escapes angle brackets in `<verified_user_facts>`
- Fail-closed `LlmProvider::erase_slot` invocation on context switches and `fork-clean`

## Tests & Gates
- Unit/integration: `core/nuka-application/tests/f1a_step1_router_and_budget_tdd.rs`, `core/nuka-application/tests/f1b_step1_rag_pipeline_tdd.rs`, `core/nuka-application/tests/f1b_step2b_tool_loop_tdd.rs` (`7` tests) + `16` unit tests in `chat_service.rs`, `router.rs`, `context_budget.rs`, `rag_service.rs`, `tool_loop.rs`
- Gate 3A/3B: re-audit `PASS` (`0 Critical / 0 High / 0 Medium`)
- Test count & measured coverage: `74` tests passing, `88.24%` line coverage (target `>= 85%`)
