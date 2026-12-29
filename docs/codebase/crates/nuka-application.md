# Module: `nuka-application` (`core/nuka-application`)

- **Status:** `G4-PASS` (`47` tests, `95.23%` line coverage; `99` tests across `domain+ports+application`)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F1A` Step 2A (backend E2E chat orchestration; expanded F1B-F4.0)
- **Requirements:** `RF-01, RF-04, RF-05, RF-09, RF-10, RF-17, RF-27, RNF-04, RNF-08, RNF-16`
- **ADRs:** `ADR-001`

## Responsibility
Application orchestration layer: `ContextBudget` with `TokenCounter`, `CascadeRouter` L0-L1 (1-retry local auto-escalation `enable_thinking`, `max_tool_steps <= 6`, best-effort `LanguagePack`, `<untrusted_data_<nonce>>` wrapping), and `ChatTurnOrchestrator` (L0 deterministic turns + L1 routed generation + `<think>` stripping + Barrier 3 Markdown sanitization). Depends solely on `nuka-domain` and `nuka-ports`.

## Key Interfaces & Entry Points
- `core/nuka-application/src/lib.rs`: crate root (`#![forbid(unsafe_code)]`), re-exports
- `core/nuka-application/src/context_budget.rs`: `ContextBudget` (`-c 4096` / `-c 8192`), `TokenCounter` trait, `HeuristicTokenCounter` (dense-JSON/code weighting, `rag_chunk_max_tokens`)
- `core/nuka-application/src/router.rs`: L0-L1 `CascadeRouter`, `SlotBoundaryTracker::force_erase_and_reset`, `CascadeRouter::reset_slot_boundary`, required `NonceProvider`, fail-closed `LlmProvider::erase_slot`
- `core/nuka-application/src/chat_service.rs`: `ChatTurnOrchestrator` (L0 deterministic turns, L1 routed generation, `<think>` stripping, Barrier 3 `sanitize_markdown_ast`, tainted history nonce-wrapping, `untrusted_context` `ContextBudget` enforcement, `system` history role rejection, `<verified_user_facts>` angle-bracket escaping)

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
- Unit/integration: `core/nuka-application/tests/f1a_step1_router_and_budget_tdd.rs` + unit tests in `chat_service.rs`, `router.rs`, `context_budget.rs`
- Test count & measured coverage: `47` tests passing (`99` across `domain+ports+application`), `95.23%` line coverage (target `>= 85%`)
