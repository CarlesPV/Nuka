# Module: `nuka-gpu-gateway` (`bins/nuka-gpu-gateway`)

- **Status:** `PRE-CODE` (scaffold)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F1B` / `F3`
- **Requirements:** `RNF-06, RNF-08`
- **ADRs:** `ADR-003`

## Responsibility
Dedicated WireGuard + TLS 1.3 mTLS gateway (`:8444`, `prod-worker-gpu`, `zero-vault-key-at-rest`) exposing 4 remote inference endpoints (incl. STT) with failover to `nuka-server`.

## Key Interfaces & Entry Points
- `bins/nuka-gpu-gateway/src/main.rs`: scaffold binary

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`crypto`, `http-client`)
- Forbidden: `bip39`, `ort`, `aws-lc-*`

## Invariants Enforced
- Zero vault keys at rest (`zero-vault-key-at-rest`)
- Zero `bip39`, `ort`, `aws-lc-*` linkage

## Tests & Gates
- Unit/mTLS integration: pending F1B / F3
- Coverage target: `>= 75%`
