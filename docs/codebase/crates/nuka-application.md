# Module: `nuka-application` (`core/nuka-application`)

- **Status:** `PRE-CODE` (scaffold)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F1A` (expanded F1B-F4.0)
- **Requirements:** `RF-01, RF-04, RF-09, RF-10, RF-17, RF-27, RNF-04`
- **ADRs:** `ADR-001`

## Responsibility
Application orchestration layer (`AgentTurnService`, intent router, GPU semaphore, CPU RAM arbiter, async lease reaper, `RwLock` revocation, L3 broker, ARSOLP workflows). Depends solely on `nuka-domain` and `nuka-ports`.

## Key Interfaces & Entry Points
- `core/nuka-application/src/lib.rs`: scaffold placeholder

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`
- Forbidden: adapters, packs, `reqwest`, `ort`, `aws-lc-*`, direct wall-clock calls, `unsafe`

## Invariants Enforced
- `#![forbid(unsafe_code)]` (enforced on implementation)
- All time injected via `nuka_ports::Clock`

## Tests & Gates
- Unit/proptest: pending F1A
- Coverage target: `>= 85%`
