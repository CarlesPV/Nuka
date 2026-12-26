# Module: `nuka-server` (`core/nuka-server`)

- **Status:** `G4-PASS` (`feat/f0-openmetrics`; `19/19` `sku-personal`, `20/20` `sku-b2b-f40`, `19/19` `sku-b2c-f4x` PASS, `89.15%` line cov, `http/metrics.rs` `91.37%`, empirical release idle `VmRSS = 16.69 MiB <= 192 MiB`)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F0` closeout (OpenAPI 3.1 freeze + OpenMetrics `:8445 GET /metrics` + clean `<= 192 MiB RSS` build COMPLETE; full REST/WSS API in F1A-F4.0)
- **Requirements:** `RF-03, RF-04, RF-26, RF-27, RNF-05, RNF-09, RNF-12, RNF-13, RNF-15, RNF-16, RLEG-05, RLEG-10, RLEG-12`
- **ADRs:** `ADR-001`

## Responsibility
Main Axum + WSS backend binary and unified `nuka-server admin` CLI (no separate `nuka-admin` crate exists). Wires core crates and SKU-selected packs (`sku-personal`, `sku-b2b-f40`, `sku-b2c-f4x`).

## Key Interfaces & Entry Points
- `core/nuka-server/src/lib.rs` + thin `core/nuka-server/src/main.rs`: fail-closed `disable_core_dumps()` (`RLIMIT_CORE = 0`) on Unix, `RedactingJsonLayer`, `Command::Serve`
- `core/nuka-server/src/cli.rs`: `Command::Serve` and `AdminCommand` (`InitVault`, `RevokeDevice`, `ImportCrl`, `Backup`, `RestoreDr`, `Reencrypt`, `AuditVerify`, `KillSwitch`, `Export` with `ExportTarget::Openapi`)
- `core/nuka-server/src/error.rs`: RFC 9457 `application/problem+json` error mapping
- `core/nuka-server/src/seed.rs`: `open_strict_0600` (`O_NOFOLLOW` + `fstat` `0600` + `stdin` fallback; zero secrets in argv/env)
- `core/nuka-server/src/admin.rs`: all 9 operational subcommands incl. `ExportTarget::Openapi`, zero raw SQL, `restic` arg-injection validation + `--exclude nuka_ephemeral.db*` + `--exclude nuka_ephemeral.db.key`, atomic `0600` `.nukb` blob staging via `write_json_atomic_0600` (`CSPRNG` temp suffix), ET 64.4.d EU AI Act `Reg. (UE) 2026/1744` + RGPD Art. 22 + bilingual ES/EN export, accurate `sbom-info` with `symphonia-common =0.6.1`
- `core/nuka-server/src/openapi.rs`: `build_openapi_v1`, `openapi_v1_json` (`utoipa 6.0.0`, `MIT OR Apache-2.0`), 37 API v1 paths / 49 strict schemas with `additionalProperties: false`; `/metrics` marked `F0`/`implemented` with additive `application/openmetrics-text` + `503` `ProblemDetails`; frozen at `contracts/openapi.v1.json`
- `core/nuka-server/src/http/metrics.rs`: `MetricsRegistry`, `tag_matched_route_middleware`, `metrics_http_middleware`, `handle_get_metrics` (OpenMetrics 1.0.0 `application/openmetrics-text; version=1.0.0; charset=utf-8` + trailing `# EOF\n` on loopback-only `127.0.0.1:8445`, all 14 mandatory families from `docs/04_Ingenieria_Seguridad_y_QA.md` section 6.2, closed route/worker allowlists, zero PII/tenant leakage, non-finite float rejection, live `/proc/self/status` `VmRSS` and `/proc/meminfo` `MemAvailable`, hardened headers, `503` RFC 9457 `ProblemDetails` on storage error)
- `core/nuka-server/src/http/mod.rs` + `core/nuka-server/src/http/audit.rs` + `core/nuka-server/src/http/health.rs`: `GET /healthz`, `GET /readyz`, `GET /metrics` (instrumented via `MetricsRegistry` on `AuditHttpState`), `build_server_router`, `validate_loopback_bind`, `serve_loopback`, `GET /api/v1/audit/epochs`, `POST /api/v1/audit/dr-challenge`, `POST /api/v1/audit/dr-ack`, `AuditHttpState::new_zeroizing`, `PASETO v4.public`, single-lock `RevocationCache::with_checked_read_guard`, `Idempotency-Key` SHA-256 body binding, bounded RAM caps `1024`/`4096` -> `429`, `host_spki_confirmed` + `STRONGBOX|TEE|TPM2` allowlist, `sku-b2b-f40` `VERIFIED_OFFLINE_CRL` enforcement, `ES256` DER low-S `nuka-dr-ack-v1\0`, hardened headers on all responses
- `core/nuka-server/Cargo.toml`: features `sku-personal`, `sku-b2b-f40`, `sku-b2c-f4x`, `eval-harness` (dev-only); `utoipa 6.0.0` (`MIT OR Apache-2.0`)

## Dependencies & Forbidden Imports
- Allowed: `core/*`, SKU-selected `packs/*`, `axum`, `tokio`, `clap`, `serde_json`, `utoipa 6.0.0` (`MIT OR Apache-2.0`)
- Forbidden: `ort`/`ort-sys`, `aws-lc-*`, `pack-domotics` in `sku-b2b-f40`, `eval-harness` in release, unapproved crates in `Cargo.lock`

## Invariants Enforced
- Idle RSS budget `<= 192 MiB` (measured `16.69 MiB` with `/healthz`, `/readyz`, `/metrics`), `0 bytes ort`, `0 aws-lc-*`, fail-closed `disable_core_dumps()` (`RLIMIT_CORE = 0`) on Unix, `RedactingJsonLayer`
- `contracts/openapi.v1.json` frozen zero-drift (37 paths / 49 schemas, `additionalProperties: false`, zero `/test/*` or `/v1/chat/completions`, zero floats in JCS payloads, body-only `/api/v1/rgpd/subjects/*`, `bearer_paseto` on protected `/api/v1/*`)
- `validate_loopback_bind` / `serve_loopback` enforce loopback-only bind fail-closed
- `sku-b2b-f40` excludes `pack-domotics` and enforces `VERIFIED_OFFLINE_CRL` on `dr-ack`
- Zero secrets in argv/env (`open_strict_0600` / `stdin`), `AuditHttpState::new_zeroizing`, `CSPRNG` temp suffix in `write_json_atomic_0600`; hardened security headers on all HTTP responses

## Tests & Gates
- DAG verification: `core/nuka-server/tests/hexagonal_dag.rs`
- Step 5 TDD suite: `core/nuka-server/tests/step5_admin_and_dr_http_tdd.rs`
- Step 6 TDD suites: `core/nuka-server/tests/step6_openapi_and_serve_tdd.rs`, `core/nuka-server/tests/step6_openmetrics_tdd.rs` (`2/2` tests)
- Gate 3A (`nuka-cybersecurity`) & 3B (`nuka-compliance-licensing`): `PASS` (0 Critical, 0 High, 0 Medium; 4 Low non-blocking notes; `0` `Cargo.toml`/`Cargo.lock` changes; `18/18` `cargo-deny 0.22.3` PASS; OpenAPI non-breaking diff PASS; `gitleaks` 0 leaks)
- Gate 4: `19/19` `sku-personal`, `20/20` `sku-b2b-f40`, `19/19` `sku-b2c-f4x` PASS; `89.15%` line coverage (`http/metrics.rs` `91.37%`, target `>= 75%`); empirical release idle `VmRSS = 16.69 MiB <= 192 MiB` (`scripts/check_server_rss.sh` verifies `/healthz`, `/readyz`, `/metrics` HTTP 200 + `# EOF\n`)
