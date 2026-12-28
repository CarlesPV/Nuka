# Module: `nuka-application` (`core/nuka-application`)

- **Status:** `G4-PASS` (`29` tests, `>= 95%` line coverage; required `NonceProvider`, `SlotBoundaryKey.conversation_id`, hard LLM error propagation, dense-JSON/code token weighting, `rag_chunk_max_tokens` enforcement)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F1A` Step 1 (expanded F1B-F4.0)
- **Requirements:** `RF-01, RF-04, RF-05, RF-09, RF-10, RF-17, RF-27, RNF-04, RNF-08, RNF-16`
- **ADRs:** `ADR-001`

## Responsibility
Application orchestration layer (`ContextBudget`, `CascadeRouter` L0-L1 with 1-retry local auto-escalation `enable_thinking`, `max_tool_steps <= 6`, best-effort `LanguagePack`, and `<untrusted_data_<nonce>>` wrapping). Depends solely on `nuka-domain` and `nuka-ports`.

## Key Interfaces & Entry Points
- `core/nuka-application/src/lib.rs`: crate root (`#![forbid(unsafe_code)]`), re-exports
- `core/nuka-application/src/context_budget.rs`: `ContextBudget` (`-c 4096` / `-c 8192` token accounting & truncation budgets)
- `core/nuka-application/src/router.rs`: L0-L1 `CascadeRouter`, local escalation (`enable_thinking`), `max_tool_steps <= 6`, `<untrusted_data_<nonce>>` wrapping, and `LlmProvider::erase_slot` lifecycle

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`
- Forbidden: adapters, packs, `reqwest`, `ort`, `aws-lc-*`, direct wall-clock calls, `unsafe`

## Invariants Enforced
- `#![forbid(unsafe_code)]`
- All time injected via `nuka_ports::Clock`
- External/untrusted context wrapped in `<untrusted_data_<nonce>>` and taint-monotonic
- Fail-closed `LlmProvider::erase_slot` invocation on context switches

## Tests & Gates
- Unit/integration: `core/nuka-application/tests/f1a_step1_router_and_budget_tdd.rs`
- Test count & measured coverage: `29` tests passing (incl. `router_l1.txt` parity, `Ctx4096` prompt budget fit, `conversation_id` slot erase, hard error propagation, dense JSON/code estimation, oversized RAG chunk guard), target `>= 85%`
