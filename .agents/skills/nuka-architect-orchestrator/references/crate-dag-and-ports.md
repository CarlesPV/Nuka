# Nuka v5.4.0 Crate DAG (15 Crates) and 24 `nuka-ports` Traits

Source of truth: `docs/03_Documento_de_Arquitectura.md` (`DOC-ARQ-003`, Section 9.1-9.2) and `docs/04_Ingenieria_Seguridad_y_QA.md` (Section 1.2, Section 5.2).

## Exact 15-Crate Cargo Workspace

Total workspace crates: **15** (`9 core/` + `4 packs/` + `2 bins/`). No separate `nuka-admin` crate exists; admin CLI lives inside `nuka-server admin`.

### `core/` (9 Crates)

| Crate | Kind | Allowed Workspace Dependencies | Key Constraints |
| :--- | :--- | :--- | :--- |
| `nuka-domain` | lib | *(none)* | `#![forbid(unsafe_code)]`, 0 I/O, 0 network, 0 clock. Pure entities, `LanguageCode`, L0-L3, Taint/Spillover, Rust PII Scrubber, Barrier 1, JCS 0-float. |
| `nuka-ports` | lib | `nuka-domain` | `#![forbid(unsafe_code)]`, defines all **24 exact traits**. |
| `nuka-infra-common` | lib | `nuka-domain` *(optional where needed)* | `default = []`, **5 orthogonal features** (table below). No workspace adapters or packs. |
| `nuka-application` | lib | `nuka-domain`, `nuka-ports` | `#![forbid(unsafe_code)]`, `AgentTurnService`, Router, GPU semaphore, CPU RAM arbiter, Lease reaper, `RwLock` revocation, L3 broker logic, RGPD/ARSOLP. |
| `nuka-adapters-sqlcipher` | lib | `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`crypto`) | `rusqlite 0.44.0`, `bundled-sqlcipher-vendored-openssl` (`SQLCipher 4.21.0 / SQLite 3.54.1` `blk-89a688`, target `4.22.0 / 3.55.0`), `fts5`, `sqlite-vec 0.1.9` (`xRename = 0`), exclusive `ci-system-sqlite` feature. **`0 reqwest`**, **`0 ort`**, **`0 aws-lc-*`**. |
| `nuka-adapters-ai` | lib | `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`crypto`, `http-client`) | `llama-server` client (`erase_slot`, `body_model`, `0500 --slot-save-path`), `models.lock.json` verifier (`28` entries / `8` pinned incl. `5` `prompts/*.txt`), `tier:cloud_byo` (F2), UDS IPC clients, mTLS `:8444` client, `whisper.cpp`, `symphonia =0.6.1` + `rubato`. **`0 ort`**. |
| `nuka-adapters-mcp` | lib | `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`crypto`, `http-client`) | Dual MCP (`ADR-010`) on `rmcp >= 3.15.0`: Class A `stdio_sandboxed` + Class B `streamable_http_broker`. |
| `nuka-adapters-push` | lib | `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`crypto`, `http-client`) | Self-hosted `UnifiedPush/ntfy` (`wg_internal_pinned`), opaque `wake_id`. `0 fcm_blind`. |
| `nuka-server` | bin | `core/*` + SKU-selected `packs/*` | Axum + WSS (`<= 192 MiB RSS` idle), `utoipa 6.0.0`, CLI `nuka-server admin` (incl. `export openapi`). Features: `sku-personal`, `sku-b2b-f40` (excludes `pack-domotics`), `sku-b2c-f4x`, `eval-harness` (dev-only, OFF in release). **`0 ort`**, **`0 aws-lc-*`**. |

### `packs/` (4 Crates)

Packs have **zero mutual dependencies**. Network access goes solely through `nuka-infra-common` (`http-client`), and Class A MCP goes through `nuka-ports::SandboxRunner`.

| Crate | Purpose | SKU Inclusion |
| :--- | :--- | :--- |
| `pack-personal` | `CalendarProvider` (CalDAV priority, BYO-OAuth Google Calendar, `.ics` via `SandboxRunner`) | `sku-personal`, `sku-b2b-f40`, `sku-b2c-f4x` |
| `pack-search` | `SearchProvider` (`search.query` -> Rust PII scrubber/NER -> BYO `SearXNG` `loopback_searxng`) | `sku-personal`, `sku-b2b-f40`, `sku-b2c-f4x` |
| `pack-domotics` | `SmartHomeBridge` (HA `:8123` `lan_ha`, Wyoming/ESPHome, `microWakeWord`, L2 whitelist) | `sku-personal`, `sku-b2c-f4x` (**EXCLUDED from `sku-b2b-f40`**) |
| `pack-corporate` | `MailProvider` (M365/Gmail/Nextcloud, 0 IMAP), `Jira Cloud v3`, OIDC SSO opt., `Qdrant+LUKS` opt. (`loopback_qdrant`, `corporate_intranet_allowlist`) | `sku-b2b-f40` |

### `bins/` (2 Crates)

| Crate | Allowed Deps & Critical Bans | Purpose |
| :--- | :--- | :--- |
| `nuka-tts-worker` | `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`c2pa` in F4.0 only), `rubato`, **`ort = "=2.0.0-rc.15"` (`default-features = false, features = ["std", "ndarray", "load-dynamic"]`)** (-> `2.0.0` GA) | **ONLY crate allowed to link `ort`/`ort-sys`**. **`0 reqwest`**, **`0 bip39`**, **`0 aws-lc-*`**. Runs `kokoro-v1.0.onnx` + `AudioSeal` (F4.0) over UDS. |
| `nuka-gpu-gateway` | `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`crypto`, `http-client`) | `:8444` WireGuard + TLS 1.3 mTLS (`prod-worker-gpu`, `zero-vault-key-at-rest`). **`0 bip39`**, **`0 ort`**, **`0 aws-lc-*`**. |

## 5 Orthogonal Features of `nuka-infra-common` (`default = []`)

1. `crypto` (F0+): BIP-39 NFKD, HKDF-SHA256 `nuka-<domain>-v1\0`, decoupled `app_aead_kek`, SQLCipher DEK, `STREAM` (`NUKB`), `NUKT`, `ES256` DER low-S, split Ed25519 keys, direct `PASETO v4.public` on `ed25519-dalek 3.0` + `base64` (0 `pasetors`/`orion`), `x509-parser`, `mlock`, `subtle`, `RedactingJsonLayer`/`Redacted<T>`.
2. `http-client` (F0+): `SafeHttpClient` anti-SSRF with 6 isolated profiles (`lan_ha`, `loopback_searxng`, `loopback_qdrant`, `wg_internal_pinned`, `corporate_intranet_allowlist`, `public_strict`).
3. `c2pa` (F4.0+ only): `c2pa-rs` with `default-features = false, features = ["rust_native_crypto"]`. **`0 reqwest`**, **`0 openssl`**, **`0 file_io`**.
4. `ota` (F4.0+ only): TUF-lite root `2-of-3` YubiKeys + delegated `crl_signer_ed25519` + atomic `< 30 s` rollback.
5. `otel` (F4.0+ opt-in): OpenTelemetry exporter when an SME requires corporate telemetry.

In F0-F3, always check/deny `nuka-infra-common` with `--no-default-features --features crypto,http-client`.

## All 24 Exact `nuka-ports` Traits

| # | Trait | Notes |
| :---: | :--- | :--- |
| 1 | `LlmProvider` | Chat, reasoning (`enable_thinking`), structured JSON output, required `erase_slot` (fail-closed KV/SSM clear) |
| 2 | `VisionProvider` | Isolated VLM turns (`tools = []`, `RAG = 0`) |
| 3 | `SttProvider` | Parameterized by `LanguageCode` (ISO 639-1) |
| 4 | `TtsProvider` | Parameterized by `LanguageCode` (ISO 639-1) |
| 5 | `AudioDecoder` | Streaming PCM decode (`symphonia =0.6.1` + `rubato`) |
| 6 | `EmbeddingProvider` | `Qwen3-Embedding-0.6B` MRL `768d` + L2 renorm |
| 7 | `RerankProvider` | `bge-reranker-v2-m3` INT8 Stage-2 |
| 8 | `OcrProvider` | `doc_ingest_worker_py` (`0 torch`) |
| 9 | `PiiScrubber` | Parameterized by `LanguageCode` (Rust deterministic + F2 `GLiNER2`) |
| 10 | `DiarizationProvider` | Ephemeral intra-meeting CPU speakers (`diarization_enabled = 0` default) |
| 11 | `VectorStore` | `sqlite-vec 0.1.9` `INT8[768]` / optional F4.0 `Qdrant` |
| 12 | `VaultRepository` | `nuka_vault.db` access requiring `ScopedUserCtx` |
| 13 | `EphemeralRepository` | `nuka_ephemeral.db` access (`TERCEROS` only) |
| 14 | `AuditLogRepository` | Serialized `security_audit_logs` + `audit_epoch_seals` |
| 15 | `CryptoProvider` | HKDF, AEAD, `STREAM`, `ES256`, Ed25519, `NUKT` |
| 16 | `TombstoneLedger` | `tombstones_ledger.enc` (`NUKT`) append/verify/replay |
| 17 | `MailProvider` | F4.0 B2B (`pack-corporate`, 0 IMAP, BYO-OAuth) |
| 18 | `CalendarProvider` | `pack-personal` (CalDAV priority, BYO-OAuth) |
| 19 | `SearchProvider` | `pack-search` (`search.query` -> BYO `SearXNG`) |
| 20 | `SmartHomeBridge` | F3 / F4.x (`pack-domotics`, HA `:8123` + Wyoming) |
| 21 | `PushProvider` | `UnifiedPush/ntfy` (`wake_id` opaque; future `apns_blind`) |
| 22 | `SandboxRunner` | Class A MCP / isolated Linux workers (`bwrap`+AppArmor+`seccomp`+cgroup v2) |
| 23 | `OtaUpdater` | F4.0 TUF `2-of-3` manifest verification + rollback |
| 24 | `Clock` | Mandatory deterministic time source (zero direct wall-clock calls) |

## Forbidden Transitive Edges (`cargo tree -e features --manifest-path`)

- `nuka-server` (all 3 SKUs): `0 eval-harness` (in release), `0 ort`/`ort-sys`, `0 aws-lc-sys`/`aws-lc-rs`; `sku-b2b-f40` also `0 pack-domotics`.
- `nuka-adapters-ai`: `0 ort`.
- `nuka-adapters-sqlcipher`: `0 reqwest`, `0 ort`.
- `nuka-tts-worker`: `0 reqwest`, `0 bip39`, `0 aws-lc-*`.
- `nuka-gpu-gateway`: `0 bip39`, `0 ort`, `0 aws-lc-*`.
- `nuka-infra-common --features c2pa`: `0 reqwest`, `0 openssl`.
- Stack pins: `rustls 0.23.49`, `tokio 1.54.2`, `jiff 1.1.1`, `utoipa 6.0.0`, `ort =2.0.0-rc.15` (`blk-780323`).
- All 15 crates: `0 aws-lc-sys`, `0 aws-lc-fips-sys`, `0 aws-lc-rs`.
