# Module: `pack-search` (`packs/pack-search`)

- **Status:** `PRE-CODE` (scaffold)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F1B` (NER F2)
- **Requirements:** `RF-03, RF-16`
- **ADRs:** `ADR-001`

## Responsibility
Implements `SearchProvider` (`search.query` -> Rust PII scrubber/NER -> BYO `SearXNG` via `loopback_searxng` profile). Blocked autonomously when context is `Tainted`.

## Key Interfaces & Entry Points
- `packs/pack-search/src/lib.rs`: `PACK_ID` scaffold

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`http-client`)
- Forbidden: sibling `packs/*`, `ort`, `aws-lc-*`, direct external internet egress

## Invariants Enforced
- Zero mutual dependencies with sibling packs
- Egress strictly via `loopback_searxng` profile

## Tests & Gates
- Unit/integration: pending F1B
- Coverage target: `>= 75%`
