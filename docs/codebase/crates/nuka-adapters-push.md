# Module: `nuka-adapters-push` (`core/nuka-adapters-push`)

- **Status:** `G4-PASS` (`21` tests, `84.71%` line cov)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F1B` Step 2A
- **Requirements:** `RHW-04, RNF-08, RF-17`
- **ADRs:** `ADR-001`

## Responsibility
Self-hosted `UnifiedPush/ntfy` adapter delivering opaque `wk_*` blind 0-PII wake payloads via `SafeHttpNtfyTransport` over hardened SSRF checks. Never transmits plaintext prompts, PII, or action arguments.

## Key Interfaces & Entry Points
- `core/nuka-adapters-push/src/lib.rs`: `NtfyPushAdapter`, `SafeHttpNtfyTransport`, opaque `wk_*` wake dispatch, anti-wake-storm deduplication & rate limiter

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`crypto`, `http-client`)
- Forbidden: `fcm_blind`, `firebase_messaging`, `ort`, `aws-lc-*`

## Invariants Enforced
- Opaque `wk_*` blind 0-PII wake payloads only; zero user content in push payloads
- Blocks public `ntfy.sh` endpoints; rejects `100.64.0.0/10` CGNAT and IPv4-mapped IPv6 (`::ffff:0:0/96`)
- Anti-wake-storm deduplication and rate limiting

## Tests & Gates
- Unit/integration: `core/nuka-adapters-push/tests/f1b_step2a_push_tdd.rs`
- Gate 4: `21` tests passing, `84.71%` line coverage (target `>= 75%`)
