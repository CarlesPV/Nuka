# Nuka Rust Backend Conventions (`nuka-rust-core`)

## Toolchain and Supply-Chain Rules

- **Backend OS:** 100% Linux LTS (`Ubuntu Server 26.04 LTS` prod / WSL2 `Ubuntu 26.04 LTS` dev).
- **Compiler:** `rust-toolchain.toml` pinned to `1.100.1`, MSRV `1.92`, `edition = "2024"`.
- **Supply-Chain Cooldown:** `.cargo/config.toml` sets `[registry] global-min-publish-age = "7 days"`.
- **Safety:** `#![forbid(unsafe_code)]` across pure core crates (`nuka-domain`, `nuka-ports`, `nuka-application`). `#![deny(unsafe_code)]` on adapters/server/bins (`#[allow(unsafe_code)]` permitted only in `ffi.rs`).
- **TLS / Crypto Linkage:** `rustls 0.23.49`, `tokio-rustls 0.26.6`, and `reqwest 0.13.5` set `default-features = false` with explicit `ring 0.17.14` crypto provider (`reqwest` uses feature `rustls-no-provider` + `rustls::crypto::ring::default_provider().install_default()` at startup, blocking 0.13's default `aws-lc-rs`). Zero `aws-lc-sys`, `aws-lc-fips-sys`, or `aws-lc-rs` in all 15 crates (prevents symbol clashes with SQLCipher vendored OpenSSL 3.x `Apache-2.0`).
- **Core Stack Pins:** `tokio 1.54.2`, `axum 0.8.9`, `pulldown-cmark 0.13.6`, `utoipa 6.0.0`, `rmcp >= 3.15.0` + `schemars 1.2` (JSON Schema 2020-12, not 0.8), `serde_json_canonicalizer 0.4.1`, `jiff 1.1.1` (instead of `chrono`, banned in Nuka workspace), `RustCrypto` Edition 2024 (`aes-gcm 0.11`, `p256 0.14`, `ed25519-dalek 3.0` [no `std` feature; direct `PASETO v4.public` + `base64`, 0 `pasetors`/`orion`], `bip39 3.0`), `x509-parser 0.18.1`, `ort = "=2.0.0-rc.15"` (`default-features = false, features = ["std", "ndarray", "load-dynamic"]`, tracked by `blk-780323`).
- **Per-Crate Commands:** Always run `cargo clippy -p`, `cargo check -p`, and `cargo tree -e features --manifest-path` separately per crate and SKU feature flag (`sku-personal`, `sku-b2b-f40`, `sku-b2c-f4x`). Never pass `nuka-adapters-sqlcipher` features to `nuka-server`.

## Determinism (`trait Clock`)

- All timestamps are UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SS.sssZ`) injected via `nuka_ports::Clock`.
- `clippy.toml` `disallowed-methods` bans:
  - `chrono::Utc::now`
  - `chrono::Local::now`
  - `jiff::Timestamp::now`
  - `jiff::Zoned::now`
  - `std::time::SystemTime::now`
  - `std::time::Instant::now`
- `#[allow(clippy::disallowed_methods)]` is allowed **exclusively** inside `SystemClock`.
- Zero network calls in unit or integration tests (use the 24 fakes/stubs of `nuka-ports`).

## Logging, Redaction, and Memory Budget

- **Redaction:** Wrap all secrets, tokens, keys, and PII in `Redacted<T>`. Route all `tracing` logs through `RedactingJsonLayer`, stripping PASETO/Bearer/`X-Nuka-Test-Token`, hex/base64 `>= 32 B`, BIP-39 mnemonics (`>= 12` words), DNI/NIE/CIF, IBAN mod-97, SS, and Luhn card numbers. Operational log rotation: max `30 days / 500 MB`.
- **Process Hardening:** `RLIMIT_CORE = 0`, `LimitMEMLOCK = 64M`, `mlock` for master keys/DEKs/decrypted payloads, zero plaintext temp files in `/tmp`. Pass IPC secrets only via `open_strict_0600` (`O_NOFOLLOW`, reject symlinks/group/other bits) `--api-key-file`, pipe, or `stdin` (never `argv` or `env`), validated in constant time (`subtle`).
- **2026 Rust Async & Safety Guardrails:**
  - Design async handlers/tasks to be cancellation-safe (no partial DB/file state across `tokio::select!` drop points).
  - Never hold `std::sync::Mutex`/`RwLock` guards across `.await` points.
  - Offload blocking crypto/SQLCipher/filesystem work to `tokio::task::spawn_blocking` or dedicated actor threads.
  - Set `.no_proxy()` explicitly on loopback HTTP clients (`llama-server`, `SearXNG`, `eval-harness`).
  - Enforce explicit HTTP request/response body caps and connect/read/total timeouts on every outbound client.
  - Wrap sensitive byte buffers/keys/tokens in `zeroize::Zeroizing<T>` and scrub on drop.
  - Avoid busy-spin `tokio::task::yield_now()` loops; use bounded channels, `Notify`, or `mpsc`.
- **RSS Budget:** `nuka-server <= 192 MiB RSS` idle (F0-F3 single-user) with `0 bytes ort`, `70.3 MiB` SQLCipher cache, `sqlite3_soft_heap_limit64(96 MiB)`, and `PRAGMA shrink_memory` after 10 min idle.
- **`<think>` Stripping:** Strip 100% of `<think>...</think>` blocks from `llama-server` responses before persistence or UI emission.

## Unified CLI: `nuka-server admin`

No separate `nuka-admin` crate exists. Subcommands live inside `nuka-server`:

- `init-vault` - Initialize dual SQLCipher DBs and `vault_header.json`.
- `revoke-device --bip39-recovery` - Emergency revocation (including sole `OWNER`).
- `import-crl <bundle>` - Sneakernet import of TUF-signed `android_crl_bundle.json`.
- `backup {now|status}` - Trigger or inspect atomic `restic` snapshot (`Online Backup API` + header + `STREAM` blobs).
- `restore-dr --max-epoch <128..4096>` - Deterministic HKDF epoch probe (default `128`, up to `4096`) and restore.
- `reencrypt {start|resume}` - Resumable `REENCRYPT_ALL` workflow (Runbook 2).
- `audit-verify` - Verify `security_audit_logs` HMAC chain and `audit_epoch_seals`.
- `kill-switch` - `< 100 ms` halt: freeze 5 queue/action tables, kill MCP/workers/`llama-server`, clear orphan UDS `0600` sockets.
- `export {et64|sbom-info|openapi}` - Export `ET 64.4.d` transparency sheet, SKU SBOM metadata, or frozen OpenAPI 3.1 contract (`contracts/openapi.v1.json`).

## GPU Semaphore, CPU RAM Arbiter, and Async Queues

- **GPU Semaphore Priority:** `Voice/Domotics > Chat > Secretary > Batch`. Coordinates explicit `/models/unload` before heavy batch, B2B GPU STT (`>= 16-24 GB` only), or MoE. Replicated inside `nuka-gpu-gateway`.
- **CPU RAM Arbiter:**
  - Explicit idle TTL eviction: `5 min` `nuka-tts-worker` -> `10 min` `GLiNER2` ONNX -> `15 min` `bge-reranker-v2-m3`.
  - When available RAM `< 1.5 GB`: return `HTTP 503` with `Retry-After: 30` for heavy/batch work.
  - **Exempt from `503`:** `/healthz`, `/readyz`, `POST /api/v1/devices/{id}/revoke`, `POST /api/v1/l3/actions/{action_id}/resolve`, and `POST /api/v1/l3/actions/{action_id}/reconcile`.
  - Offline queue cap when `prod-worker-gpu` is down: `<= 2 GB` or `TTL <= 24 h`, then `HTTP 503` + `Retry-After: 30`.
- **Failover (`prod-hybrid`):** `GET /internal/v1/health` timeout `<= 1.0 s` + circuit breaker (`half-open` every `5 s`). Failover `< 3 s` warm / `< 6 s` cold to Hub CPU (`Qwen3.5-2B` lazy / `Gemma 4 E2B` alt).
- **Async Queue Leases:** 3 segregated queues (`async_jobs_and_outbox`, `vault_confidential_jobs`, `ephem_async_jobs`) use `90 s` lease (`30 s` heartbeat, `T/3`), backoff `30 / 120 / 600 s`, `max_attempts = 3`, terminal `'DEAD_LETTER'` + admin `ntfy` alert.
- **Anti-Loop Quotas (`ASI08`/`ASI10`):** `max_tool_steps <= 6`, tool timeout `<= 15 s` (`<= 5 s` domotics L2), `<= 10` L1 actions/min, `<= 6` L2 actions/min, kill-switch `< 100 ms`.
