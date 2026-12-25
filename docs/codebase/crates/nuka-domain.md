# Module: `nuka-domain` (`core/nuka-domain`)

- **Status:** `IMPL` (F0 core domain types & fail-closed guards)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F0` (expanded F1A-F4.0)
- **Requirements:** `RF-01, RF-10, RLEG-01, RLEG-02, RHW-03`
- **ADRs:** `ADR-001`

## Responsibility
Pure domain entities, authorization scopes, risk levels, monotonic taint lattice, and fail-closed policy checks. Zero I/O, zero network, zero wall clock, zero workspace dependencies.

## Key Interfaces & Entry Points
- `core/nuka-domain/src/lib.rs`: `TenantId`, `UserId`, `ScopedUserCtx`, `LanguageCode`, `RiskLevel`, `TaintState`, `DomainError`, `validate_cloud_byo_allowed`

## Dependencies & Forbidden Imports
- Allowed: `serde`, `thiserror` (dev: `proptest`)
- Forbidden: any workspace crate, `tokio`, `reqwest`, `ort`, `aws-lc-*`, direct wall-clock calls, `unsafe`

## Invariants Enforced
- `#![forbid(unsafe_code)]`
- `TaintState::join` is strictly monotonic (`Tainted` absorbs `Clean`)
- `LanguageCode::is_pii_ner_verified` fails closed to `es` and `en` only
- `validate_cloud_byo_allowed` requires `Clean` + verified language + `RiskLevel::L3`

## Tests & Gates
- Unit/proptest: `core/nuka-domain/src/lib.rs` (`taint_is_strictly_monotonic`, `cloud_byo_policy_is_fail_closed`, `taint_join_is_commutative_and_absorbing`)
- Coverage target: `>= 85%`
