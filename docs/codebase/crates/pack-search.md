# Module: `pack-search` (`packs/pack-search`)

- **Status:** `G4-PASS` (`15` tests: `8` unit + `7` `f1b_step2b_pack_search_tdd`, `87.91%` line cov)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F1B` Step 2B (NER F2)
- **Requirements:** `RF-03, RF-16`
- **ADRs:** `ADR-001`

## Responsibility
Implements `SearchProvider` (`search.query` -> Rust PII scrubber/NER -> BYO `SearXNG` via `loopback_searxng` profile). Blocked autonomously when context is `Tainted`.

## Key Interfaces & Entry Points
- `packs/pack-search/src/lib.rs`: `PACK_ID`, `SearchProvider` (`LoopbackSearxng` via `loopback_searxng` profile, NFKC before PII scrubber & anti-entropy/JWT/colon-dot secret detector, `FakeClock` `<= 10 req/min`, `<= 5s` timeout, `<= 10` results, normalized stripped `SearchResultItem::url`, fail-closed taint block with 0 HTTP calls)

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`http-client`)
- Forbidden: sibling `packs/*`, `ort`, `aws-lc-*`, direct external internet egress

## Invariants Enforced
- Zero mutual dependencies with sibling packs
- Egress strictly via `loopback_searxng` profile
- Fail-closed taint block (0 HTTP calls when context is `Tainted`) and NFKC normalization before PII/secret scrubbing

## Tests & Gates
- Unit/integration: `packs/pack-search/tests/f1b_step2b_pack_search_tdd.rs` (`7` tests) + `8` unit (`15` total)
- Gate 3/4: `PASS` (`0` open findings, `87.91%` line cov, target `>= 75%`)
