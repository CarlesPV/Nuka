# Module: `nuka-server` (`core/nuka-server`)

- **Status:** `G4-PASS` (`feat/f0-step5-audit-admin`, uncommitted pending user commit review; `11/11` `sku-personal`, `12/12` `sku-b2b-f40`, `11/11` `sku-b2c-f4x` PASS, `86.44%` line coverage)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F0` Step 5 (OpenAPI 3.1 freeze + clean `<= 192 MiB RSS` build in Step 6; full REST/WSS API in F1A-F4.0)
- **Requirements:** `RF-03, RF-04, RF-26, RF-27, RNF-05, RNF-12, RNF-13, RNF-16, RLEG-05, RLEG-10, RLEG-12`
- **ADRs:** `ADR-001`

## Responsibility
Main Axum + WSS backend binary and unified `nuka-server admin` CLI (no separate `nuka-admin` crate exists). Wires core crates and SKU-selected packs (`sku-personal`, `sku-b2b-f40`, `sku-b2c-f4x`).

## Key Interfaces & Entry Points
- `core/nuka-server/src/lib.rs` + thin `core/nuka-server/src/main.rs`: `RLIMIT_CORE = 0`, `RedactingJsonLayer`
- `core/nuka-server/src/cli.rs`: `AdminCommand` (`InitVault`, `RevokeDevice`, `ImportCrl`, `Backup`, `RestoreDr`, `Reencrypt`, `AuditVerify`, `KillSwitch`, `Export`)
- `core/nuka-server/src/error.rs`: RFC 9457 `application/problem+json` error mapping
- `core/nuka-server/src/seed.rs`: `open_strict_0600` (`O_NOFOLLOW` + `fstat` `0600` + `stdin` fallback; zero secrets in argv/env)
- `core/nuka-server/src/admin.rs`: all 9 operational subcommands, zero raw SQL, `restic` arg-injection validation + `--exclude nuka_ephemeral.db*` + `--exclude nuka_ephemeral.db.key`, atomic `0600` `.nukb` blob staging, ET 64.4.d EU AI Act `Reg. (UE) 2026/1744` + RGPD Art. 22 + bilingual ES/EN export, accurate `sbom-info` with `symphonia-common =0.6.1`
- `core/nuka-server/src/http/mod.rs` + `core/nuka-server/src/http/audit.rs`: `GET /api/v1/audit/epochs`, `POST /api/v1/audit/dr-challenge`, `POST /api/v1/audit/dr-ack`, `PASETO v4.public`, single-lock `RevocationCache::with_checked_read_guard`, `Idempotency-Key` SHA-256 body binding, bounded RAM caps `1024`/`4096` -> `429`, `host_spki_confirmed` + `STRONGBOX|TEE|TPM2` allowlist, `sku-b2b-f40` `VERIFIED_OFFLINE_CRL` enforcement, `ES256` DER low-S `nuka-dr-ack-v1\0`, hardened headers on all responses
- `core/nuka-server/Cargo.toml`: features `sku-personal`, `sku-b2b-f40`, `sku-b2c-f4x`, `eval-harness` (dev-only)

## Dependencies & Forbidden Imports
- Allowed: `core/*`, SKU-selected `packs/*`, `axum`, `tokio`, `clap`, `serde_json`
- Forbidden: `ort`/`ort-sys`, `aws-lc-*`, `pack-domotics` in `sku-b2b-f40`, `eval-harness` in release, new unapproved crates in `Cargo.lock`

## Invariants Enforced
- Idle RSS budget `<= 192 MiB`, `0 bytes ort`, `0 aws-lc-*`, `RLIMIT_CORE = 0`, `RedactingJsonLayer`
- `sku-b2b-f40` excludes `pack-domotics` and enforces `VERIFIED_OFFLINE_CRL` on `dr-ack`
- Zero secrets in argv/env (`open_strict_0600` / `stdin`); hardened security headers on all HTTP responses

## Tests & Gates
- DAG verification: `core/nuka-server/tests/hexagonal_dag.rs`
- Step 5 TDD suite: `core/nuka-server/tests/step5_admin_and_dr_http_tdd.rs`
- Gate 3A (`nuka-cybersecurity`) & 3B (`nuka-compliance-licensing`) re-audits: `PASS` (0 Critical, 0 High, 0 Medium; `18/18` `cargo-deny 0.22.3` PASS; `0` new crates in `Cargo.lock`)
- Gate 4: `11/11` `sku-personal`, `12/12` `sku-b2b-f40`, `11/11` `sku-b2c-f4x` PASS; `86.44%` line coverage (target `>= 75%`)
