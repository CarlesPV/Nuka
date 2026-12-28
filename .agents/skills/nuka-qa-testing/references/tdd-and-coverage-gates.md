# TDD Pyramid, Deterministic Fakes, and Coverage Gates (Nuka v5.4.0)

Source of truth: `docs/04_Ingenieria_Seguridad_y_QA.md` sections 1.2, 2.1, and 2.2; `docs/03_Documento_de_Arquitectura.md` section 9.2; `RNF-16`.

## 1. Mandatory Test Pyramid (`70 / 20 / 10`)

| Layer | Share | Scope | Primary Tools |
|---|---|---|---|
| Unit & Property | `70%` | Pure domain rules, crypto/JCS invariants, Barrier 1-3, FSMs, Python pure units, Dart core | `cargo nextest`, `proptest`, `pytest`, `flutter test` |
| Integration & Contract | `20%` | 5 real SQLCipher integration tests, OpenAPI 3.1 contract, IPC/sandbox mocks, Rust `<think>`/Jinja/MCP tests | `cargo nextest` (`bundled-sqlcipher-vendored-openssl`), `openapi-diff` |
| E2E & AI Evals | `10%` | Physical Android/Windows E2E (`just ci-device-e2e`), CI Puerta 4 AI evals, CI Puerta 5 air-gap red-team (Workflow Gate 4) | `flutter drive` / manual-assisted E2E, `nuka-ai-redteam-evals` |

## 2. Determinism Rules & 24 `nuka-ports` Fakes

- **Clock Injection:** Inject `nuka_ports::Clock` everywhere. `clippy.toml` bans `chrono::Utc::now`, `chrono::Local::now`, `jiff::Timestamp::now`, `jiff::Zoned::now`, `std::time::SystemTime::now`, and `std::time::Instant::now` outside `SystemClock` (`#[allow(clippy::disallowed_methods)]` permitted strictly in `SystemClock`).
- **Zero Flakiness Checklist:** No real sleeps for synchronization (use channels/barriers/`Clock`), no wall-clock assertions, no shared temp filenames (`tempfile::tempdir()`), no port collisions (`127.0.0.1:0`), deterministic RNG seeds in `proptest`/tests, and clean child-process teardown on failure.
- **SQL Clock Lint:** `scripts/check_sql_clock_lint.py` over `*.sql` and `core/`, `packs/`, `bins/` forbids: `CURRENT_TIMESTAMP`, `CURRENT_DATE`, `CURRENT_TIME`, `datetime()`, `date()`, `time()`, `julianday()`, `datetime('now'`, `date('now'`, `time('now'`, `strftime(...,'now'`, `julianday('now'`, `unixepoch(`.
- **24 Hexagonal Traits with Deterministic Fakes/Stubs (`< 10 s` in GH Actions, zero GPU/network):**
  1. `LlmProvider`, `VisionProvider`, `SttProvider`, `TtsProvider`, `AudioDecoder`, `EmbeddingProvider`, `RerankProvider`, `OcrProvider`, `PiiScrubber`, `DiarizationProvider`
  2. `VectorStore`, `VaultRepository`, `EphemeralRepository`, `AuditLogRepository`, `CryptoProvider`, `TombstoneLedger`
  3. `MailProvider` (F4.0), `CalendarProvider`, `SearchProvider`, `SmartHomeBridge` (F3/F4.x), `PushProvider`, `SandboxRunner`, `OtaUpdater` (F4.0), `Clock`
- **Core `#![forbid(unsafe_code)]`:** Enforced on `nuka-domain`, `nuka-ports`, and `nuka-application`. Acyclic 15-crate DAG verified via `cargo metadata`.

## 3. Exact Line Coverage Thresholds (`cargo-llvm-cov` / `pytest` / `flutter`)

| Target Scope | Minimum Line Coverage | Execution Plane |
|---|---|---|
| `nuka-domain`, `nuka-application` | **`>= 85%`** | GH Actions Linux (core) & `just ci-nightly` (all 15 crates) |
| Remaining Rust crates (`nuka-ports`, `nuka-infra-common`, `nuka-adapters-*`, `nuka-server`, 4 `packs/`, 2 `bins/`) | **`>= 75%`** | `just ci-nightly` (workspace) |
| 3 Python workers (`rag_ner_worker_py`, `doc_ingest_worker_py`, `media_batch_worker_py`) | **`>= 80%`** | `pytest --cov` (`--cov-report=xml`) |
| Flutter `client_flutter/lib/core/` | **`>= 80%`** | `flutter test --coverage` (`lcov.info`) |

*Exclusions:* `#[cfg(test)]` blocks and OpenAPI-generated code.

## 4. Mandatory `proptest` & Golden-Vector Matrix

- **Crypto & Storage:** 1-bit flip rejection in AES-256-GCM (`nuka-aad-v1\0`), `STREAM` HKDF (`nuka-stream-blob-v1\0` + `key_version` + full header AAD + truncation), `NUKT` (`app_aead_kek` decoupled from `sqlcipher_key_epoch`), `vault_header.json` 4-epoch AAD, negative `PASETO v4.public` cases, positive `/auth/refresh` after PASETO expiry via Refresh+PoP (`nuka-refresh-pop-v1\0`), deterministic SQLCipher DEK HKDF (BIP-39 NFKD), crash-safe `rekey` probe `{epoch, epoch+1}`, and `RedactingJsonLayer` + `Redacted<T>` zero-leak fuzzing.
- **Cross-Language `ES256` & JCS:** Rust <-> Dart/Android/Windows golden vectors (CNG 64 B P1363 -> ASN.1 DER low-S, reject high-S & `float`), `nuka-sas-v1\0` (incl. `spki_sha256_primary` + `server_ed25519_audit_pubkey`), `server_confirm_otp` (8 digits, 120 s, 1 attempt), `dr-challenge`/`dr-ack` (`<= restored_epoch_id + 16`), X.509 + TUF `crl_signer_ed25519`, `APPROVE_EDITED` HTTP `422` RFC 7396, `INQUIRY` Barrier 1 (`nuka-l3-inquiry-v1\0`), `RwLock` cross-DB revocation, `ADMIN` blocked on `OWNER`, OIDC blocked on L3 (`HTTP 403`), and `EXECUTING_L3` (`120 s`) -> `UNKNOWN_EXTERNAL_OUTCOME` -> `reconcile`.
- **Taint, KV, Barrier 1, Markdown AST:** Monotonic `is_tainted`, `cloud_byo` fail-closed for `'und'` / `pii_ner_verified = false`, `POST /slots/{i}?action=erase` fail-closed, idempotent Unicode/VS/Bidi/ChatML/Gemma 4 stripping, Markdown AST blocking raw HTML / remote `<img>` / `[ref]` / `//` / `data:` / `file://` / `mailto:body= >= 256 B`.
- **3 Real Rust Integration Tests (mandatory, not mocked):**
  1. Real `<think>...</think>` stripping from `llama-server` with `enable_thinking: true`.
  2. Fail-closed startup abort on tampered Jinja GGUF SHA-256.
  3. Real JSON-RPC MCP rug-pull mock (`notifications/tools/list_changed` mutating schema -> `MCP_PIN_FAIL`).

## 5. CI Plane Cadence

- **Pre-commit (`< 15 s`):** `cargo fmt --check`, `cargo clippy -p nuka-domain -p nuka-ports -p nuka-application`, SQL clock lint, `gitleaks`, repo hygiene check.
- **Plano 1 (GH Actions public Linux, `container: ubuntu:26.04`):** Separated `cargo clippy -p` and `cargo check -p` per crate/SKU, DAG test, `cargo tree -e features --manifest-path`, `cargo nextest` core + 5 real SQLCipher tests, `cargo-llvm-cov` core, Python lint/SAST/licenses, `npm audit`, `flutter analyze`/tests.
- **Plano 2 (`just ci-pre-push` WSL2 ext4 + `sccache`, `< 2-3 min`):** Full 15-crate Linux build, `cargo nextest` + `proptest`, fast SQLCipher checks, `verify_py_licenses.py`, `scripts/check_openapi_diff.py`.
- **Plano 3 (`just ci-nightly` WSL2 ext4 + GPU):** Full 15-crate `cargo-llvm-cov`, `verify_models_lock.py`, 10 s SQLCipher stress + `REENCRYPT_ALL`, `cargo-fuzz`, `cargo-mutants` (F1D), `Hypothesis` (F2/F3), CI Puerta 4 AI evals (`DeepEval`), CI Puerta 5 air-gap red-team + release DAST (Workflow Gate 4), SBOM/16 KB/trivy.
