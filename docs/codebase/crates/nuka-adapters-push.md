# Module: `nuka-adapters-push` (`core/nuka-adapters-push`)

- **Status:** `PRE-CODE` (scaffold)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F1B`
- **Requirements:** `RHW-04, RNF-08`
- **ADRs:** `ADR-001`

## Responsibility
Self-hosted `UnifiedPush/ntfy` adapter delivering opaque `wake_id` payloads over `wg_internal_pinned` profile. Never transmits plaintext prompts, PII, or action arguments.

## Key Interfaces & Entry Points
- `core/nuka-adapters-push/src/lib.rs`: scaffold placeholder

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`crypto`, `http-client`)
- Forbidden: `fcm_blind`, `firebase_messaging`, `ort`, `aws-lc-*`

## Invariants Enforced
- Opaque `wake_id` only; zero user content in push payloads

## Tests & Gates
- Unit/integration: pending F1B
- Coverage target: `>= 75%`
