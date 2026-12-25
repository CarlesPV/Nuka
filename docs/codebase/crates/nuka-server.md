# Module: `nuka-server` (`core/nuka-server`)

- **Status:** `IMPL` (admin CLI scaffold + SKU feature gates + DAG test)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F0` (REST/WSS API in F1A-F4.0)
- **Requirements:** `RF-03, RF-04, RF-26, RF-27, RNF-05, RNF-12, RNF-16, RLEG-05, RLEG-10, RLEG-12`
- **ADRs:** `ADR-001`

## Responsibility
Main Axum + WSS backend binary and unified `nuka-server admin` CLI (no separate `nuka-admin` crate exists). Wires core crates and SKU-selected packs (`sku-personal`, `sku-b2b-f40`, `sku-b2c-f4x`).

## Key Interfaces & Entry Points
- `core/nuka-server/src/main.rs`: `AdminCommand` (`InitVault`, `RevokeDevice`, `ImportCrl`, `Backup`, `RestoreDr`, `Reencrypt`, `AuditVerify`, `KillSwitch`, `Export`)
- `core/nuka-server/Cargo.toml`: features `sku-personal`, `sku-b2b-f40`, `sku-b2c-f4x`, `eval-harness` (dev-only)

## Dependencies & Forbidden Imports
- Allowed: `core/*`, SKU-selected `packs/*`, `axum`, `tokio`, `clap`, `serde_json`
- Forbidden: `ort`/`ort-sys`, `aws-lc-*`, `pack-domotics` in `sku-b2b-f40`, `eval-harness` in release

## Invariants Enforced
- Idle RSS budget `<= 192 MiB`, `0 bytes ort`, `0 aws-lc-*`
- `sku-b2b-f40` excludes `pack-domotics`

## Tests & Gates
- DAG verification: `core/nuka-server/tests/hexagonal_dag.rs`
- Deny checks: all 3 SKU features verified with `cargo-deny 0.22.3`
- Coverage target: `>= 75%`
