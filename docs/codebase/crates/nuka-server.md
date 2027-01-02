# Module: `nuka-server` (`core/nuka-server`)

- **Status:** `G4-PASS` (`feat/f1b-step2b-packs-mcp`, uncommitted awaiting review; `69` `sku-personal` + `2` `sku-b2b-f40` capabilities tests; `76.80%` line cov; idle `VmRSS = 18.50 MiB <= 192 MiB`)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F1B` Step 2B (runtime `GET /api/v1/capabilities` intersection; plus Step 2A merged into `develop@e3520d9`)
- **Requirements:** `RF-01, RF-03, RF-04, RF-10, RF-12, RF-13, RF-17, RF-25, RF-26, RF-27, RNF-03, RNF-05, RNF-08, RNF-09, RNF-11, RNF-12, RNF-13, RNF-15, RNF-16, RLEG-01, RLEG-05, RLEG-09, RLEG-10, RLEG-12, RHW-04`
- **ADRs:** `ADR-001`

## Responsibility
Main Axum + WSS backend binary and unified `nuka-server admin` CLI (no separate `nuka-admin` crate exists). Wires core crates and SKU-selected packs (`sku-personal`, `sku-b2b-f40`, `sku-b2c-f4x`).

## Key Interfaces & Entry Points
- `core/nuka-server/src/lib.rs` + `main.rs` + `cli.rs` + `error.rs` + `seed.rs`: fail-closed `RLIMIT_CORE = 0`, `RedactingJsonLayer`, `Command::Serve` (optional `--llama-url`, `--llama-model`, `--llama-api-key-file`, dev-only `#[cfg(feature = "eval-harness")] --eval-token-file`, default `max_tokens = 938`), 9 `AdminCommand` subcommands, `open_strict_0600`
- `core/nuka-server/src/admin.rs`: 9 operational subcommands incl. `ExportTarget::Openapi`, `restic` `.key` exclusion, ET 64.4.d ES/EN export, `sbom-info` (`symphonia-common =0.6.1`)
- `core/nuka-server/src/openapi.rs`: `utoipa 6.0.0`, 37 API v1 paths / strict schemas (`additionalProperties: false`); `36` implemented HTTP operations incl. 6 Auth/Devices + 4 RAG + 4 L3 routes + `PUT /api/v1/devices/{id}/push-endpoint` (`x-nuka-status: "implemented"`), zero eval routes; frozen at `contracts/openapi.v1.json`
- `core/nuka-server/src/http/auth.rs`: 6 Auth/Devices routes (`POST /api/v1/devices/pair`, `POST /api/v1/devices/{id}/confirm-sas`, `POST /api/v1/devices/{id}/rotate-key`, `GET /api/v1/devices`, `POST /api/v1/devices/{id}/revoke`, `POST /api/v1/auth/refresh`) + `PUT /api/v1/devices/{id}/push-endpoint`, `PairingQrPayload` (`60 s` TTL), `PAIR_OTP_TTL_MS` (`120 s`), `MAX_PAIR_ATTEMPTS = 3`, `MAX_PAIRING_BOOTSTRAPS = 256`, rate limits (`10/min/IP` pair, `60/min/IP` & `30/min/device` refresh), `SESSION_TTL_30D_MS`, `RevocationNotice` broadcast for real-time WSS disconnect
- `core/nuka-server/src/http/l3.rs`: 4 L3 HITL routes, `RwLock` cross-DB revocation guard
- `core/nuka-server/src/http/chat.rs`: `GET /api/v1/capabilities` (intersects compiled `active_packs()` with runtime `list_pack_runtime_states` / `mcp_servers_registry` `enabled` flags, zero OpenAPI drift), `GET/POST /api/v1/conversations`, `GET .../messages`, `POST .../fork-clean` (fail-closed `erase_slot(0)` -> `503`), `POST .../cancel`, `GET/PATCH/DELETE /api/v1/memories`, `GET/PUT/DELETE /api/v1/rules`, `POST /api/v1/reports/ai-abuse`
- `core/nuka-server/src/http/rag.rs`: 4 RAG routes (`POST /api/v1/rag/documents`, `GET /api/v1/rag/documents`, `POST /api/v1/rag/search`, `DELETE /api/v1/rag/documents/{id}`), `MAX_CHUNKS_PER_DOCUMENT = 512`, `namespaces.len() <= 2` dedup, `MAX_TERCEROS_TTL_SECS` (`30 d`), `HYBRID_SEARCH_TOP_K = 30`, `embed_768_array`
- `core/nuka-server/src/http/ws.rs`: `POST /api/v1/ws/ticket` (30 s single-use CSPRNG, `429` at cap) and `GET /api/v1/ws` (rejects `?ticket=`/`Sec-WebSocket-Protocol` `401`, 3 s first-frame JSON auth, `> 64 KiB` close `1009`, `spawn_blocking` + `select!` same-socket `chat.cancel`, mid-turn `RevocationCache` re-check + `RevocationNotice` disconnect -> close `1008`, WS `TERCEROS` RAG -> atomic 2-phase spillover via `used_terceros_rag`, `L3_ACTION_REQUIRED`/`L3_INQUIRY_REQUIRED`/`L3_ACTION_UPDATED` broadcasts, CSPRNG 128-bit `nonce_provider` closing `G3-MED-01`, persistence error propagation, monotonic `seq`)
- `core/nuka-server/src/http/audit.rs`: DR/audit routes, cross-route `(method, route)` `IdempotencyKey` isolation, deterministic `Clock`-backed bounded `RateLimiter` (`120/min/session` API, `30/min/device` ws/ticket, `60/min/session` WS turns -> `429` + `Retry-After`)
- `core/nuka-server/src/http/eval_harness.rs`: strictly `#[cfg(feature = "eval-harness")]` (`404` in release): `load_eval_token_file` (`0600`/`O_NOFOLLOW` via `load_api_key_file`) + `with_eval_token_zeroizing`, `POST /v1/chat/completions` & `POST /test/agent-turn` (`ContextWindowProfile::Ctx8192`, `422 Unprocessable Entity` on deterministic `DomainError` policy rejections, `nuka-default`/`nuka-thinking`, strict loopback `Host`, constant-time token auth, 0 `reasoning_content`, fail-closed `eval_token: None`)
- `core/nuka-server/src/http/metrics.rs` + `health.rs`: `/healthz`, `/readyz`, OpenMetrics 1.0.0 `:8445 /metrics` (14 families, `MatchedPath` route normalization across all new F1A templates, bounded cardinality, 0 PII)
- `core/nuka-server/Cargo.toml`: `axum` `ws` & `matched-path` (`tokio-tungstenite 0.29.0` MIT / `tungstenite 0.29.0` MIT OR Apache-2.0), `tokio` `time` & `sync`, features `sku-personal`, `sku-b2b-f40`, `sku-b2c-f4x`, `eval-harness` (dev-only)

## Dependencies & Forbidden Imports
- Allowed: `core/*`, SKU-selected `packs/*`, `axum`, `tokio`, `clap`, `serde_json`, `utoipa 6.0.0` (`MIT OR Apache-2.0`)
- Forbidden: `ort`/`ort-sys`, `aws-lc-*`, `pack-domotics` in `sku-b2b-f40`, `eval-harness` in release, unapproved crates in `Cargo.lock`

## Invariants Enforced
- Idle RSS budget `<= 192 MiB` (measured `18.50 MiB`; stripped thin-LTO release binary `16.23 MiB`, no `panic = "abort"`), `0 bytes ort`, `0 aws-lc-*`, fail-closed `RLIMIT_CORE = 0`, `RedactingJsonLayer`
- `contracts/openapi.v1.json` frozen zero-drift vs `develop` (37 paths / 49 schemas, zero eval routes, `bearer_paseto` on protected `/api/v1/*`)
- Loopback-only `serve`, `sku-b2b-f40` excludes `pack-domotics` & enforces `VERIFIED_OFFLINE_CRL`, zero secrets in argv/env, hardened security headers

## Tests & Gates
- Suites: `tests/hexagonal_dag.rs`, `tests/step5_admin_and_dr_http_tdd.rs`, `tests/step6_openapi_and_serve_tdd.rs`, `tests/step6_openmetrics_tdd.rs`, `tests/f1a_eval_harness_cli_tdd.rs`, `tests/f1a_auth_devices_http_tdd.rs`, `tests/f1b_step1_rag_http_tdd.rs`, `tests/f1b_step2a_l3_http_tdd.rs`, `tests/f1b_step2b_capabilities_http_tdd.rs`, unit/route tests in `http/{auth,chat,rag,l3,ws,eval_harness}.rs`
- Gate 3A/3B: `PASS` (`0 Critical / 0 High / 0 Medium`; Gate 3B `0` blockers; `18/18` `cargo-deny` PASS; `gitleaks` `0` leaks)
- Gate 4: `69` `sku-personal` (incl. `3` `f1b_step2b_capabilities_http_tdd`) + `2` `sku-b2b-f40` `f1b_step2b_capabilities_http_tdd`; `76.80%` line cov; `VmRSS = 18.50 MiB <= 192 MiB`
