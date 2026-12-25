# Nuka v5.4.0 Codebase Change Log

Reverse-chronological log of Gate 5 synced changes under `docs/codebase/`.

## 2026-12-25 - Day-1 CUDA LLM Spike PASS & Qwen3.5-4B Pinning (`feat/spike-day1-llm`)

- **Requirements:** `RHW-01`, `RHW-02`, `RNF-04`, `RNF-08`, `RNF-10`, `RNF-15`, `RF-01`
- **Summary:**
  - Completed Day-1 Spike Gate 2 on `dev-win-rtx3060ti` (WSL2 `Ubuntu 26.04.1 LTS`, NVIDIA RTX 3060 Ti 8192 MiB, CUDA Toolkit `12.4.131` `sm_86`) with `llama.cpp` `1.2.0-dev+26d4e03` (`[qwen3.5-4b]` from `ggml-org/Qwen3.5-4B-GGUF`, `Apache-2.0`).
  - Verified all 4 blocking LLM gates: peak VRAM `4137 MiB` (`-c 4096`) and `4253 MiB` (`-c 8192`, well below `5324 MiB` / `5.2 GB`); exact Router Mode erase contract `body_model` (`POST /slots/0?action=erase` with `{"model":"qwen3.5-4b"}` + read-only `0500` `--slot-save-path` so `action=erase` returns HTTP `200` and `action=save` fails closed HTTP `500`); `canary_leaked=false` (zero SSM/Gated DeltaNet bleed, no fallback to `[gemma4-e4b-alt]` needed); per-request `enable_thinking` toggle (`reasoning_content_len=0` vs `531`, `think_tag_after_strip=false`); manual 154-line audit of `models/templates/qwen35_audited.jinja`.
  - Pinned `runtimes.llama_cpp.version_or_commit` and the 3 Spike artifact SHA-256 hashes in `models.lock.json` (`verify_models_lock.py --allow-pending` PASS: `3 pinned, 20 pending`).
  - Widened GGUF Jinja header scan window in `scripts/spike_day1_llm.sh` (`8 MiB` -> `32 MiB`) and added `reasoning_content_len` telemetry; updated `docs/guides/spike_day1_llm_setup.md`, `docs/codebase/SPIKE_LOG.md`, and `docs/codebase/INDEX.md`.
- **Gate Status:** Day-1 Spike Gates 1-5 all `PASS` (`blk-d2c59e` resolved); `verify_models_lock.py --allow-pending`, `verify_models_lock_and_venvs.py`, `check_hygiene.py`, and `check_code_docs_sync.py` PASS.
- **Breaking Changes:** None.

## 2026-12-25 - SAFEHTTP-02 Resolution (WgInternalPinned SPKI+mTLS) (`feat/resolve-safehttp02`)

- **Requirements:** `RNF-07`, `RNF-08`, `RNF-09`, `RNF-13`
- **Summary:**
  - Resolved `SAFEHTTP-02` (`blk-3d2bc5`) in `core/nuka-infra-common/src/http_client.rs`: added `WgClientIdentity` (zeroized `Zeroizing<Vec<u8>>` PKCS#8 key, redacted `Debug`, constant-time `PartialEq`), `WgInternalTlsConfig` (`primary_spki_sha256`, optional `backup_spki_sha256`, mandatory `client_identity`), `compute_spki_sha256_from_der`, `PinnedSpkiServerVerifier` (strict DER no-trailing-bytes, `UnixTime` validity window check, constant-time SPKI SHA-256 primary/backup pin verification, TLS 1.2 fail-closed rejection, explicit `ring` TLS 1.3 signature verification), single-load zeroized `CertifiedKey::keys_match()` + `SingleClientCertResolver` mTLS client auth, and strict fail-closed `SafeHttpClient::new()` validation (rejects missing/zeroed/mismatched `wg_tls` on `WgInternalPinned`, rejects `wg_tls: Some(...)` on non-`WgInternalPinned` profiles).
  - Wired existing workspace deps `x509-parser`, `subtle`, and `zeroize` into `http-client` feature (`core/nuka-infra-common/Cargo.toml`; 0 new crates).
  - Added deterministic loopback TLS 1.3 mTLS + SPKI test suite `core/nuka-infra-common/tests/wg_mtls_spki_tdd.rs` (10 tests).
  - Updated `docs/codebase/crates/nuka-infra-common.md`, `docs/codebase/INVARIANTS.md` (`INV-11`), and `docs/codebase/INDEX.md`.
- **Gate Status:** Gate 3 Security & Compliance Re-Audit PASS (0 Critical, 0 High, 0 Medium); Gate 4 `nuka-infra-common` (`crypto,http-client`) PASS (`43` tests: 23 `http-client`, 20 `crypto`; `83.27%` line coverage, `http_client.rs` `80.80%`, target `>= 75%`; workspace total `91` Rust tests); Gate 5 synced via `check_code_docs_sync.py`.
- **Breaking Changes:** `SafeHttpClient::new()` now strictly requires valid `wg_tls` on `SafeHttpProfile::WgInternalPinned` and forbids `wg_tls: Some(...)` on all other profiles.

## 2026-12-25 - Develop Integration (Step 3) & Tier-2 Operational Memory System (`develop` @ `7f7fbe8`)

- **Requirements:** `RNF-16`, `RNF-15`, `RNF-13` (governance & developer/multi-agent workflow)
- **Summary:**
  - Merged `feat/f0-step3-domain-infra` (`92955be`) into `develop` (`9fc8a49`) following the Ubuntu 26.04 CI fixes (`dc766b2`: pinned Flutter `3.38.2`, Rust `1.100.1`, standalone `gitleaks` job, `sqlcipher+fts5` smoke test).
  - Integrated Tier-2 operational memory system (`7f7fbe8`): `.agents/scripts/project_memory.py` + `test_project_memory.py` (`8/8` tests), `SessionStart`/`PostToolUse`/`Stop` workspace hooks (`.agents/hooks/`), `nuka-project-memory` skill, `AGENTS.md` Rule 7, and `.gitignore` enforcement for `.agents/state/`.
  - Updated `docs/codebase/INDEX.md`, added `INV-19` to `docs/codebase/INVARIANTS.md`, and backfilled the complete Phase 0 Steps 1-3 milestone history and 4 tracked blockers into gitignored `.agents/state/` via `project_memory.py`.
- **Gate Status:** Tier-1 `check_code_docs_sync.py` PASS; Tier-2 `.agents/state/` seeded and verified via `project_memory.py status` / `briefing`.
- **Breaking Changes:** None.

## 2026-12-25 - Phase 0 Step 3: Pure Domain, 24 Port Fakes, Crypto & SafeHttpClient (`feat/f0-step3-domain-infra`)

- **Requirements:** `RF-01`, `RF-10`, `RF-17`, `RF-27`, `RNF-05`, `RNF-07`, `RNF-08`, `RNF-09`, `RNF-13`, `RNF-15`, `RNF-16`, `RLEG-01`, `RLEG-02`, `RLEG-04`, `RLEG-05`, `RLEG-06`, `RLEG-10`, `RHW-03`
- **Summary:**
  - Branched `feat/f0-step3-domain-infra` from `develop` (`dc766b2`, including Ubuntu 26.04 CI fixes).
  - Implemented `core/nuka-domain` (8 pure `#![forbid(unsafe_code)]` modules: `lib.rs`, `autonomy.rs`, `barrier1.rs`, `jcs.rs`, `language.rs`, `markdown_ast.rs`, `pii.rs`, `revocation.rs`): `ActionId` scope prefixing, `ConversationTaintModel` anti-downgrade/spillover/fork-clean, Barrier 1 true-fixpoint `<think>` and control/bidi sanitization + nonce wrapping, Markdown AST sanitizer, ES/EN deterministic PII scrubber (DNI/NIE/CIF/IBAN/SS/Luhn), `L3ActionMachine` + RFC 7396 `APPROVE_EDITED` validator, JCS no-float helpers, and `RevocationCache`. Verified with 42 tests and `93.55%` line coverage (`>= 85%` target).
  - Implemented `core/nuka-ports` (`lib.rs`, `fakes.rs`): all 24 exact hexagonal port traits plus 24 deterministic in-memory fakes (incl. `FakeClock`). Verified with 4 tests and `89.01%` line coverage (`>= 75%` target).
  - Implemented `core/nuka-infra-common` (`crypto` + `http-client` orthogonal features, `system_clock.rs`): split crypto into 9 modules (`mod.rs`, `kdf.rs`, `aead.rs`, `stream.rs`, `nukt.rs`, `signing.rs`, `paseto.rs`, `x509_crl.rs`, `redaction.rs`) with direct `PASETO v4.public` on `ed25519-dalek 3.0` + `base64` (replacing `pasetors`/`orion` to keep 0 CVEs under the 7-day publish cooldown); `SafeHttpClient` across 6 SSRF-isolated profiles enforcing HTTPS-only on strict profiles and hop-by-hop redirect validation; `RedactingJsonLayer` with PEM/BIP-39/PII/token masking. Verified with 33 tests and `83.25%` line coverage (`>= 75%` target).
  - Independent Gate 3 Security & Compliance Audit flagged `BLOCK` -> all 17 findings remediated -> Re-Audit `PASS` (0 Critical / 0 High).
  - Fixed `scripts/check_sql_clock_lint.py` `.venv` directory pruning, aligned `NOTICE`/`docs/02`/`docs/03`/skills with direct `PASETO v4.public`, and confirmed full Gate 4 `just ci-pre-push` PASS (`18/18` `cargo-deny`, `0 aws-lc-*`, `0` leaks, `81` Rust tests passing).
- **Gate Status:** Gate 0-4 PASS for Phase 0 Step 3 (`nuka-domain`, `nuka-ports`, `nuka-infra-common`); Gate 5 synced via `check_code_docs_sync.py`.
- **Breaking Changes:** Replaced `core/nuka-infra-common/src/crypto.rs` single file with `core/nuka-infra-common/src/crypto/` module directory; replaced planned `pasetors`/`orion` with direct `PASETO v4.public` on `ed25519-dalek 3.0` + `base64`.

## 2026-12-25 - Phase 0 Bootstrap & Day-1 Spike (`feat/f0-bootstrap`)

- **Requirements:** `RNF-05`, `RNF-07`, `RNF-08`, `RNF-09`, `RNF-10`, `RNF-12`, `RNF-13`, `RNF-14`, `RNF-15`, `RNF-16`, `RLEG-01`, `RLEG-02`, `RLEG-04`, `RLEG-05`, `RLEG-10`, `RHW-01`, `RHW-02`, `RHW-03`
- **Summary:**
  - Scaffolded full 15-crate hexagonal Rust workspace (`core/`, `packs/`, `bins/`), 3 isolated Python `uv` workers (`workers/`), and native Flutter client (`client_flutter/`).
  - Implemented F0 foundations in `nuka-domain` (`ScopedUserCtx`, `LanguageCode`, `RiskLevel`, monotonic `TaintState`, `validate_cloud_byo_allowed`), `nuka-ports` (24 exact port traits + `FakeClock`), `nuka-infra-common` (`nuka-<domain>-v1\0` tags, `Redacted<T>`, `SafeHttpProfile`, `SystemClock`), and `nuka-server` (`admin` CLI stub + `hexagonal_dag.rs` test).
  - Recorded Day-1 Spike empirical results in `SPIKE_LOG.md` (SQLCipher `4.21.0` + `sqlite-vec 0.1.9` PASS, `docling-slim` clean fallback activated, `models.lock.json` 23 entries schema PASS, WSL2 sandbox PASS, LLM/SSM canary script ready).
  - Configured 4-tier CI (`.github/workflows/ci.yml` incl. `sku-b2c-f4x` clippy/check), `justfile`, `deny.toml` (`18/18` `cargo-deny 0.22.3` PASS with pinned `sqlcipher-src@421.0.0`/`422.0.0`), hardened opt-in BYO `docker-compose.yml` (digest-pinned `ntfy v2.39.0` TLS `:2586` `deny-all`, `valkey 8.1-alpine` ACL on `internal: true`, `searxng` `read_only` + `tmpfs`), fail-closed `verify_session_token` in Python workers, hygiene scripts (`scripts/verify_py_licenses.py` passing on all 3 runtime workers), and initialized `docs/codebase/` AI-first living Markdown registry (5 root docs, 15 crate cards, 3 worker cards, 7 Flutter cards).
- **Gate Status:** Gate 0-4 passed for F0 scaffold (independent Gate 3/4 re-audit PASS; LLM live Spike pending); Gate 5 synced via `check_code_docs_sync.py`.
- **Breaking Changes:** None (initial bootstrap).
