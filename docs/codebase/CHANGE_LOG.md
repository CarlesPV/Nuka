# Nuka v5.4.0 Codebase Change Log

Reverse-chronological log of Gate 5 synced changes under `docs/codebase/`.

## 2026-12-29 - Rust Build Profiles, CI Compose Validation & Dev Disk Hygiene (`feat/build-compose-hygiene`)

- **Requirements:** `RNF-05`, `RNF-08`, `RNF-10`, `RNF-13`, `RNF-14`, `RNF-15`, `RNF-16`, `RHW-01`, `RHW-02`, `RHW-04`
- **Summary:**
  - Branched `feat/build-compose-hygiene` from `develop` @ `32fff62`. Zero new external dependencies (`Cargo.lock`, `.cargo/config.toml`, `deny.toml`, `NOTICE` untouched).
  - `Cargo.toml`: added `[profile.dev]` (`debug = "line-tables-only"`), `[profile.dev.package."*"]` (`debug = false`), and `[profile.release]` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, explicitly omitting `panic = "abort"` due to `core/nuka-domain/src/revocation.rs` `catch_unwind` and Tokio/Axum task isolation).
  - `.github/workflows/ci.yml`: added `CARGO_INCREMENTAL: "0"` to top-level `env`, added `compose` path filter (`^docker-compose\.yml$`) in `changes`, and added lightweight `compose-config` job (`docker compose config --quiet` + `--profile byo-push --profile byo-search config --quiet`).
  - `docker-compose.yml`: added `init: true` and `logging` (`driver: json-file`, `max-size: "10m"`, `max-file: "3"`) on `ntfy`, `valkey`, and `searxng` (all pinned `tag@sha256` digests and container security hardening preserved; live `healthcheck`/`user:`/`/etc/searxng` deferred to F1B/F2 Docker testing).
  - `justfile`: exported `CARGO_INCREMENTAL := env_var_or_default("CARGO_INCREMENTAL", "0")` (enabling `sccache` caching of workspace crates), added `check-compose` (WSL2+Linux compatible via `WSLENV`) and fail-closed `clean-cov` recipes.
  - `scripts/setup_wsl2_dev.sh`: added non-destructive `~/.bashrc` recommendation for `CARGO_TARGET_DIR="$HOME/.cache/nuka-target"`, `RUSTC_WRAPPER="sccache"`, and `CARGO_INCREMENTAL=0`.
  - `docs/guides/dev_disk_and_build_hygiene.md`: added manual-only disk/Docker/VHDX/WSL2/Rust target hygiene guide (`Optimize-VHD` + `diskpart` fallback, `ntfy_state` `--volumes` warning, `.wslconfig`, NTFS `./target/` migration, `cargo sweep --time 14` caveat, `llvm-cov`/`fuzz`/`mutants` cleanup, deferred F1B/F2 Compose notes).
  - Empirical clean ext4 benchmark (`rustc 1.100.1`, `CARGO_INCREMENTAL=0`, no `sccache`):
    - Release `nuka-server` binary: `23,167,176 B` (`22.09 MiB`) -> `17,013,232 B` (`16.23 MiB`, `-26.6%`)
    - Release `nuka-server` idle `VmRSS`: `18,984 KiB` (`18.54 MiB`) -> `18,516 KiB` (`18.08 MiB` scratch / `18.24 MiB` `just check-server-rss`, `<= 192 MiB`)
    - Release `target/`: `754,724 KiB` (`737.04 MiB`) -> `723,660 KiB` (`706.70 MiB`, `-4.1%`)
    - Release clean build time: `106 s` -> `193 s` (`+87 s`, expected for `lto = "thin"` + `codegen-units = 1`)
    - Dev test (`nuka-server`) `target/`: `2,453,860 KiB` (`2.34 GiB`) -> `1,044,912 KiB` (`1.00 GiB`, `-57.4%`)
    - Single dev `nuka-server` executable: `198,736,192 B` (`189.53 MiB`) -> `57,401,352 B` (`54.74 MiB`, `-71.1%`)
- **Gate Status:** Gate 0 `PASS`, Gate 1 `PASS`, Gate 3A (`nuka-cybersecurity`) `PASS` (`LOW-1`/`LOW-2` remediated), Gate 3B (`nuka-compliance-licensing`) `PASS` (`0` findings), Gate 4 (`nuka-qa-testing`) `PASS` (`just check-compose` PASS, `just ci-pre-push` exit `0`, `253/253` workspace Rust + `30` `sku-b2b-f40` + `29` `sku-b2c-f4x` + `29` `eval-harness` + `26` OpenAPI diff + `12` router golden + `18/18` `cargo-deny` + `cargo llvm-cov` core `92.73%`/`87.37%` PASS + `just check-server-rss` `18.24 MiB` PASS + `gitleaks` 0 leaks), Gate 5 synced via `check_code_docs_sync.py`.
- **Breaking Changes:** None (build/CI/Compose/dev-hygiene improvements only).

## 2026-12-29 - Phase 1A Step 2B: Flutter Client, `NukaMascotPainter`, Shiny Greeting Trigger, SPKI Pinning & Safe Markdown (`feat/f1a-step2b-flutter-client`)

- **Requirements:** `RF-05`, `RF-10`, `RF-12`, `RF-23`, `RF-24`, `RNF-08`, `RNF-09`, `RNF-16`, `RLEG-09`, `RLEG-13`, `RHW-03`
- **Summary:**
  - Branched `feat/f1a-step2b-flutter-client` from `develop` @ `80d769f` (already includes `F1A Step 2A` `526fdec` and `feat/mascot-husky-redesign` `80d769f`). Zero new dependencies added to `client_flutter/pubspec.yaml`.
  - `client_flutter/lib/core/`:
    - Added `core/security/sha256.dart` (`NukaSha256`), `core/security/spki_pinning.dart` (`SpkiPinVerifier` initializing `SecurityContext(withTrustedRoots: false)`), and `core/security/session_config.dart`.
    - Added `core/api/nuka_api_client.dart` (`HttpNukaApiClient`: 1 MiB body cap, HTTP redirects disabled, zero raw server error reflection, WS first-frame JSON auth, 64 KiB frame cap, monotonic `seq`) and `core/api/nuka_api_repository.dart`.
    - Added `core/markdown/safe_markdown.dart` (`SafeMarkdownView`: `O(N)` parser, nested/fullwidth/unclosed `<think>` fail-closed stripping, explicit URI allowlist).
    - Updated `lib/app.dart` to enforce `FLAG_SECURE` on initial mount and across tab switches.
  - `client_flutter/lib/features/nuka_mascot/`:
    - Implemented `nuka_mascot_painter.dart` (`NukaMascotPainter` 1:1 Canela suave husky geometry & palette `#84604E` / `#A8836F` / `#50372B`), `nuka_mascot_widget.dart` (`reducedMotion` aware), `nuka_shiny_overlay.dart` (`NukaShinyOverlay`), and `mascot_controller.dart` (standalone/greeting Shiny trigger).
  - `client_flutter/lib/features/assistant_chat/` & `memory_manager/`:
    - Implemented `assistant_chat_page.dart` (`AssistantChatPage`: EU AI Act Art. 50 disclosure, taint banner, fork-clean, cancel, `SafeMarkdownView`), `chat_controller.dart`, and `ai_abuse_report_dialog.dart` (0-PII `POST /api/v1/reports/ai-abuse`).
    - Implemented `memory_manager_card.dart` (`MemoryManagerCard`: Layer-2 quarantine vs verified distinction + user context rules UI) and `memory_controller.dart`.
  - `client_flutter/test/`: added `f1a_step2b_api_and_ws_test.dart`, `f1a_step2b_chat_and_memory_ui_test.dart`, `f1a_step2b_mascot_painter_test.dart`, and `f1a_step2b_security_and_markdown_test.dart` (`64/64` total Flutter tests).
- **Gate Status:** Gate 3A (`nuka-cybersecurity`) `9` findings remediated -> Re-Audit `PASS`. Gate 3B (`nuka-compliance-licensing`) `1` finding (`G3B-01`) remediated -> Re-Audit `PASS`. Gate 4 (`nuka-qa-testing`) `PASS` (`64/64` Flutter tests, `89.90%` overall / `88.77%` `lib/core/` line coverage, `0` analyzer issues, `0` new deps, all verification scripts `PASS`). Gate 5 synced via `check_code_docs_sync.py`.
- **Breaking Changes:** None (additive Flutter Step 2B implementation; awaiting user review before commit).

## 2026-12-29 - Mascot & Logo Husky Redesign (`feat/mascot-husky-redesign`)

- **Requirements:** `RF-24`
- **Summary:**
  - Renamed branch `tmp/mascot-husky-concepts` -> `feat/mascot-husky-redesign` (from `develop` @ `526fdec`).
  - Updated all 12 official SVG brand/mascot assets (`nuka_mascot_rig.svg`, `nuka_mascot_free.svg`, `nuka_icon_light.svg`, `nuka_icon_dark.svg`, `nuka_icon_small.svg`, `nuka_icon_small_light.svg`, `nuka_adaptive_foreground.svg`, `nuka_notification_mono.svg`, `nuka_splash_light.svg`, `nuka_splash_dark.svg`, `nuka_wordmark_light.svg`, `nuka_wordmark_dark.svg`) and `nuka_mascot_demo.html` (both main rig SVG and `#shiny-overlay` SVG) under `assets/branding_v3/` to the approved Canela suave husky redesign (`#84604E` / `#A8836F` / `#50372B`, triangular-rounded husky ears with inner fur tufts, rounded forehead mask, sculpted rounded cheek ruffs, intermediate antifaz eye border, `-10%` top-shadowed ice-blue iris `r=5.3` with `#FAFDFE` sclera, and consistent `eyes_happy`/`eyes_sleep`/`eyes_confused`/`eyes_shiny` + clipped `.pupils` for `thinking`).
  - Updated `design/nuka_mascot.js` (per-instance scoped `${id}_*` clipPath/gradient IDs) and `design/moodboard.html` (Canela Nuka `#84604E` / Canela suave `#A8836F` swatches); removed temporary exploration directory `design/mascota_exploracion/`.
  - Preserved `tokens.json`, `nuka_tokens.dart` (`client_flutter/` byte-identical copy), `nuka_mascot_state_machine.json`, and 25 `ui_icons/` unchanged (`NukaMascotPainter` remains scoped to `F1A Step 2B`).
- **Gate Status:** Gate 3 independent Security & Compliance Audit (`Gemini Helium`) `PASS` (0 findings: strict CSP `script-src 'self'`, 0 inline scripts/event handlers, 0 external URLs, 0 unsafe SVG tags, 0 DOM XSS sinks, 0 forbidden Unicode/emojis, All Rights Reserved vector hygiene intact). Gate 4 independent QA & Design Verification (`Gemini Helium`) `PASS` (`verify_tokens_parity_and_wcag.py` exit `0`, `scripts/check_hygiene.py` exit `0`, `39/39` SVGs valid XML with `0` duplicate IDs, `0` legacy path/hex remnants across `55` files; `flutter` CLI not on host PATH). Gate 5 synced via `check_code_docs_sync.py`.
- **Breaking Changes:** None (visual geometry & fur palette upgrade preserving 100% of rig IDs, CSS hooks, and `nuka_mascot_state_machine.json` contract).

## 2026-12-29 - Phase 1A Step 2A: Backend E2E Chat, Memory, Rules, WSS Streaming, AI-Abuse Report & Eval-Harness (`feat/f1a-step2a-chat-backend`)

- **Requirements:** `RF-01`, `RF-02`, `RF-05`, `RF-10`, `RF-11`, `RF-12`, `RF-27`, `RNF-04`, `RNF-05`, `RNF-08`, `RNF-09`, `RNF-11`, `RNF-13`, `RNF-15`, `RNF-16`, `RLEG-01`, `RLEG-05`, `RLEG-09`
- **Summary:**
  - Branched `feat/f1a-step2a-chat-backend` from `develop` @ `5e1784e` (uncommitted working tree awaiting user review before commit).
  - `Cargo.toml` / `Cargo.lock` / `NOTICE`: enabled `axum` `ws` & `matched-path` (`tokio-tungstenite 0.29.0` MIT / `tungstenite 0.29.0` MIT OR Apache-2.0) and `tokio` `time` & `sync`; updated `NOTICE` Section 2; `18/18` `cargo-deny` PASS, 0 copyleft, 0 `aws-lc-*`, 0 `ort` outside `nuka-tts-worker`.
  - `core/nuka-application/`: added `TokenCounter` + `HeuristicTokenCounter` in `context_budget.rs`, `SlotBoundaryTracker::force_erase_and_reset` / `CascadeRouter::reset_slot_boundary` in `router.rs`, and `chat_service.rs` (`ChatTurnOrchestrator` L0 deterministic turns + L1 routed generation + `<think>` stripping + Barrier 3 `sanitize_markdown_ast` + tainted history nonce-wrapping + `untrusted_context` `ContextBudget` enforcement + `system` history role rejection + `<verified_user_facts>` angle-bracket escaping). Line coverage `95.23%`, `47` tests (`99` across `domain+ports+application`).
  - `core/nuka-adapters-ai/`: added `LlamaRouterClient::tokenize_count` (`POST /tokenize`, closing `G3-MED-02` alongside `TokenCounter`) and `SyncLlamaProvider` implementing `nuka_ports::LlmProvider`. Line coverage `77.34%`, `24` tests.
  - `core/nuka-adapters-sqlcipher/`: added `chat_store.rs` (`conversations`, `messages` + 2-phase atomic `TERCEROS` Taint Spillover w/ `72 h` ephemeral chat TTL per Unified Retention Table + `CONFIDENTIAL` vault freeze + chronological vault/ephemeral merge + `fork_clean_conversation` 0 inherited context/title/summary + Layer 2 `user_profile_memories` quarantine `is_tainted = 0` + `user_context_rules` `OWNER`/`ADMIN` corporate floor enforcement & zero caller PK oracle + `record_ai_abuse_report` 0-PII `note_present`/`note_sha256` + closed category allowlist + `trace_id` validation). Line coverage `86.00%`, `53` normal + `2` nightly tests.
  - `core/nuka-server/`:
    - `http/chat.rs`: `GET /api/v1/capabilities`, `GET/POST /api/v1/conversations`, `GET /api/v1/conversations/{id}/messages`, `POST /api/v1/conversations/{id}/fork-clean` (fail-closed `erase_slot(0)` -> `503` on failure), `POST /api/v1/conversations/{id}/cancel`, `GET/PATCH/DELETE /api/v1/memories`, `GET/PUT/DELETE /api/v1/rules`, `POST /api/v1/reports/ai-abuse`.
    - `http/ws.rs`: `POST /api/v1/ws/ticket` (30 s single-use CSPRNG, `429` at cap) and `GET /api/v1/ws` (rejects `?ticket=`/`Sec-WebSocket-Protocol` `401`, 3 s first-frame JSON auth, `> 64 KiB` close `1009`, non-blocking `spawn_blocking` + `select!` for same-socket `chat.cancel`, mid-turn `RevocationCache` re-check before DB write & each delta -> close `1008`, CSPRNG 128-bit `nonce_provider` closing `G3-MED-01`, persistence error propagation, monotonic `seq`).
    - `http/audit.rs`: cross-route `(method, route)` `IdempotencyKey` isolation + deterministic `Clock`-backed bounded `RateLimiter` (`120/min/session` API, `30/min/device` ws/ticket, `60/min/session` WS turns -> `429` + `Retry-After`).
    - `http/eval_harness.rs` (`#[cfg(feature = "eval-harness")]`, `404` in release): `POST /v1/chat/completions` (`nuka-default`/`nuka-thinking`, strict loopback `Host`, constant-time token auth, 0 `reasoning_content`, fail-closed unset `eval_token: None`) and `POST /test/agent-turn`.
    - `http/metrics.rs`: `MatchedPath` route normalization across all new F1A templates (bounded cardinality, 0 PII).
    - `cli.rs` / `main.rs`: optional `--llama-url`, `--llama-model`, `--llama-api-key-file` on `serve` (default `max_tokens = 938`).
    - `openapi.rs` + `contracts/openapi.v1.json`: 10 endpoints marked `x-nuka-status: "implemented"` (early pull-forward of `/api/v1/ws`, `/api/v1/ws/ticket` [F1B] and `/api/v1/reports/ai-abuse` [F2]), optional `memory_id`/`rule_id` query params on `DELETE`, zero breaking diff vs `develop`, zero eval routes.
    - Line coverage `77.30%`, `29` `sku-personal`, `30` `sku-b2b-f40`, `29` `sku-b2c-f4x`, `29` `sku-personal,eval-harness`; empirical release idle `VmRSS = 18.79 MiB <= 192 MiB`; Release DAST `PASS` (`404` on `/test/agent-turn` and `/v1/chat/completions`).
- **Gate Status:** Gate 3A (`nuka-cybersecurity`) initial `BLOCK` (`6` Medium / `1` grouped Low) remediated -> Re-Audit `PASS` (`0` Critical/High/Medium/Low). Gate 3B (`nuka-compliance-licensing`) initial `BLOCK` (`2` Medium RGPD) remediated -> Re-Audit `PASS` (`0` Critical/High/Medium/Low). Gate 4 (`nuka-qa-testing`) `PASS` (`just ci-pre-push` exit `0`, `253/253` workspace Rust tests + `2/2` nightly + `26` OpenAPI diff + `12` router golden). Gate 5 synced via `check_code_docs_sync.py`.
- **Breaking Changes:** None (additive F1A Step 2A endpoints, optional `memory_id`/`rule_id` query params on `DELETE`, optional `serve` `--llama-*` flags; zero breaking OpenAPI diff vs `develop`).

## 2026-12-28 - Post-Audit Targeted Security, License & Guardrail Hardening (Pre-F1A Step 2)

- **Requirements:** `RF-10`, `RNF-08`, `RNF-09`, `RNF-13`, `RNF-15`, `RNF-16`, `RLEG-01`, `RLEG-10`
- **Summary:**
  - `core/nuka-domain/src/markdown_ast.rs`: hardened Barrier 3 against second-order link `dest_url` breakout (percent-encoding `(`, `)`, `<`, `>`, quotes, `\`, whitespace), inline-code backtick breakout (dynamic delimiter length per CommonMark), indented/fenced code-block fence breakout (buffered body + dynamic backtick fence >= 3), and info-string injection (`sanitize_code_lang`).
  - `core/nuka-domain/src/barrier1.rs`: hardened `match_think_tag` to fail closed (O(n) linear scan to `>` or EOF) on `<think ...>` tags exceeding `MAX_THINK_ATTR_BYTES = 512`, nested `<`, invisible-char padding, or unclosed EOF; added clean-text fast-path and `MAX_SANITIZE_PASSES = 256` fail-closed cap in `sanitize_untrusted_text`.
  - `core/nuka-domain/src/jcs.rs`: enforced RFC 7493 I-JSON safe integer bounds `-(2^53 - 1)..=(2^53 - 1)` in `validate_no_float` (eliminating `serde_json_canonicalizer` `f64` precision loss / SHA-256 collisions) and added `UniqueKeyValue` rejecting duplicate JSON object keys at any depth in `parse_json_no_float`.
  - `core/nuka-infra-common/src/crypto/redaction.rs`: lowered `HEX_SECRET_RE` to `>= 32` chars, added vendor API-key prefix scrubbing (`AIza`, `gh[pousr]_`, `github_pat_`, `hf_`, `sk-`), added key-value/JSON secret scrubbing + sensitive tracing field-name redaction in `JsonFieldVisitor`, and extended BIP-39 word delimiters (`.`, `_`, `|`).
  - `.agents/skills/nuka-rust-core/scripts/check_rust_invariants.py`, `packs/*/src/lib.rs`, `bins/*/src/main.rs`: fixed `path.parts[0]` bug (`path.relative_to(root).parts[0]`) and added `#![deny(unsafe_code)]` across all 4 `packs/*` and 2 `bins/*` crates.
  - `workers/doc_ingest_worker_py/{pyproject.toml,uv.lock}`, `justfile`, `.github/workflows/ci.yml`, `NOTICE`: removed `shapely` (bundled LGPL-2.1 `libgeos*.so`), added `libgeos,libquadmath` to `--forbid-native-symbols` and `opencv-python,opencv-python-headless,scipy,shapely` to `--forbid-modules`, fixed `justfile` `ci-nightly` `--lock models.lock.json` flag, and aligned `NOTICE` facts (`SQLCipher 4.21.0`/`SQLite 3.54.1` note, `pyclipper`, `pypdfium2` third-party notices).
- **Breaking Changes:** None.

## 2026-12-28 - Pre-F1A-Step-2 Hardening, CI Parity, Valkey 9.2.2 & Version Alignment (`fix/f1a-hardening-skills-a11y-versions`)

- **Requirements:** `RNF-04`, `RNF-08`, `RNF-13`, `RNF-15`, `RNF-16`, `RLEG-05`
- **Summary:**
  - Branched `fix/f1a-hardening-skills-a11y-versions` from `develop` @ `a13f962` (`feat/f1a-step1-llm-router` merged).
  - `core/nuka-domain/`, `core/nuka-application/`, `core/nuka-infra-common/`, `core/nuka-adapters-sqlcipher/`: fixed `APPROVE_EDITED` benign `http://`/`https://` URI rejection, hardened `strip_thinking_blocks` lookahead (invisibles/fullwidth/NBSP/attributes), fixed TGSS `is_valid_spanish_ss` mod-97 rule, made `RevocationCache` fail-closed + monotonic, added `SlotBoundaryKey.conversation_id` + required `NonceProvider` + fail-fast LLM error propagation + dense-JSON/code token weighting + `rag_chunk_max_tokens` guard, added `SafeHttpClient` `.no_proxy()`/timeouts/`read_bounded_bytes`/custom header stripping, made `REENCRYPT_ALL` Phase 2 & 9 crash-resume idempotent, unified length-prefixed `compute_seal_hash_hex`, made `SqlCipherAuditRepo` derive per-epoch HMAC keys, hardened `NuktFileStore` non-mutating atomic persistence, added `O_NOFOLLOW`/`0600` ephemeral key read + `0600` precreate before `ATTACH` + `busy_timeout` before WAL + `#![deny(unsafe_code)]` on `nuka-infra-common`/`nuka-adapters-mcp`/`nuka-adapters-push` (`212/212` Rust workspace tests PASS).
  - `client_flutter/`, `assets/branding_v3/`, `design/`: upgraded to `Flutter 3.50.4` / `Dart 3.14.4` / `flutter_riverpod 3.5.0` (`material_ui`/`cupertino_ui`), applied WCAG 2.2 AA/AAA Palette A "Hielo" + `controlBorder >= 3:1` + high-contrast themes + focus rings, built adaptive Material 3 `NukaShell` (`NavigationBar`/`NavigationRail`/`NavigationDrawer`, `Ctrl+1..4`, OS locale + reduced motion), fixed 200% `TextScaler` reflow on `assistant_chat`, and added `a11y_and_adaptive_test.dart` (`23/23` Flutter tests PASS, 0 analyzer issues).
  - `.agents/skills/` (all 13 Nuka skills excl. `docx-generator`), `AGENTS.md`, `.agents/hooks/`, `.agents/scripts/`, `scripts/`: added 3 progressive-disclosure references (`accessibility-eaa-wcag22.md`, `adaptive-responsive-layouts.md`, `wcag22-aaa-and-eu-legal-ux.md`), aligned canonical versions & Day-1 Spike truth, fixed script bugs (`verify_models_lock_and_venvs.py` Windows crash, `symphonia-common`, `v4.public.`, `/etc/apparmor.d/bwrap-userns-restrict`), consolidated hygiene & SQL-clock scripts (`11/11` scripts PASS).
  - `docker-compose.yml`: upgraded `valkey` to digest-pinned `valkey/valkey:9.2.2-alpine@sha256:63acba13b60aa26caba528dd1db935fc635607daf043cd49f76162187059784c`.
  - `.github/workflows/ci.yml`: pinned `flutter-version: "3.50.4"`, added `persist-credentials: false` to all 6 `actions/checkout` steps, added `prompts/` to the `evals_js` change filter, synced `cargo tree` banned-dep checks with `justfile` (`reqwest`/`bip39` in `nuka-tts-worker`, `bip39`/`ort` in `nuka-gpu-gateway`, `ort` in `nuka-adapters-ai`), and wired `cargo llvm-cov report --json` into `check_coverage_thresholds.py --rust-json evals/reports/cov_core.json --allow-missing-bucket`.
  - `evals/generators/`: tightened `validate_router_golden.py` to enforce `requires_tools == (route == "MCP_AGENT")` and added negative unit tests in `test_router_golden_validator.py`.
  - `docs/03_Documento_de_Arquitectura.md` & `docs/04_Ingenieria_Seguridad_y_QA.md`: surgical version alignment (`utoipa 6.0.0`, `rustls 0.23.49`, `tokio 1.54.2`, `Flutter 3.50.4`, `Dart 3.14.4`, `flutter_riverpod 3.5.x`).
  - Gate 5 doc sync across `docs/codebase/{INDEX,SPIKE_LOG,INVARIANTS,CHANGE_LOG}.md`, `docs/codebase/crates/nuka-adapters-ai.md`, `README.md`, and `SECURITY.md` (resolved `openssl-src 300.6.1+3.6.3`, `models.lock.json` `28`/`8`/`20`, `INV-22` `16.69 MiB`, `LlamaRouterClient` async adapter note, `37` Python worker tests, active `F1A` status).
- **Breaking Changes:** None.

## 2026-12-27 - Phase 1A Step 1: `nuka-adapters-ai`, `ContextBudget`, Router L0-L1, Pinned `prompts/` & Playbook B Generator (`feat/f1a-step1-llm-router`)

- **Requirements:** `RF-01`, `RF-02` (`G4-PASS`), `RF-05`, `RNF-04`, `RNF-08` (`G4-PASS`), `RNF-15` (`G4-PASS`), `RNF-16` (`G4-PASS`)
- **Summary:**
  - Branched `feat/f1a-step1-llm-router` from `develop` @ `602e3f0` (`feat/f0-openmetrics` merged & deleted). Zero new external crates in `Cargo.lock` (`18/18` `cargo-deny 0.22.3` PASS).
  - `core/nuka-ports/`: promoted `LlmProvider::erase_slot` to a required fail-closed trait method (exact 24 traits preserved); updated `FakeLlmProvider` with `erase_calls()` and `fail_erase_with()` (`4` tests, `83.23%` line coverage).
  - `core/nuka-application/`: implemented `#![forbid(unsafe_code)]` `src/context_budget.rs` (`-c 4096`/`-c 8192`) and `src/router.rs` (`CascadeRouter` L0-L1, 1-retry local auto-escalation `enable_thinking`, `max_tool_steps <= 6`, best-effort `LanguagePack`, `<untrusted_data_<nonce>>` wrapping, byte-for-byte `prompts/router_l1.txt` parity & `Ctx4096` budget test); added `tests/f1a_step1_router_and_budget_tdd.rs` (`25` tests, `95.96%` line coverage, target `>= 85%`).
  - `core/nuka-adapters-ai/`: implemented `#![deny(unsafe_code)]` (`0 ort`, `0 aws-lc-*`) `src/{api_key.rs, error.rs, llama_client.rs, models_lock.rs, preset_config.rs}` covering loopback-only `LlamaRouterClient` (`.no_proxy()`, `cache_prompt: false`, fail-closed `POST /slots/{i}?action=erase` with `body_model`, `<think>` stripping, VLM `tools=[]`/`RAG=0`), `0600`+`O_NOFOLLOW` API key loading, single-open `O_NOFOLLOW` `models.lock.json` + `prompts/*.txt` SHA-256 verification, and `llama_presets*.ini` validation (`[qwen3.5-4b]` `ctx-size = 8192`, `image-max-tokens = 1024`, validated `4253 MiB <= 5324 MiB`); added `tests/f1a_step1_llama_and_lock_tdd.rs` (`22` tests, `77.36%` line coverage, target `>= 75%`).
  - `prompts/` + `models.lock.json`: hardened and SHA-256 pinned all 5 compact templates (`system_es.txt` 348 est tok, `system_en.txt` 330 est tok, `router_l1.txt` 313 est tok, `citations.txt` 95 est tok, `verified_user_facts.txt` 75 est tok; combined ES 518 / EN 500 <= 650 `Ctx4096` cap) covering strict trust hierarchy, anti-IPI/Jinja/control-token isolation, zero plain/encoded PII/canary/`<think>` disclosure, safe Markdown/URI rules, L2/L3 & memory quarantine, and EU AI Act Art. 5/50; expanded `models.lock.json` to `28` entries (`8` pinned) verified by `verify_models_lock.py --only-format prompt`.
  - `evals/generators/` + `evals/datasets/router_golden_es_en.jsonl`: added isolated dev-only Playbook B generator (`generate_router_golden.py` using `gemini-helium` + `thinking_level=high` + cross-language exclusion + per-cell retry, `validate_router_golden.py`, `test_router_golden_validator.py`; `11/11` tests PASS) and generated/validated the 150-case balanced ES/EN router golden dataset (`75` ES / `75` EN, `30`/route, `15`/cell, `0` PII/secrets/hygiene issues, wired into `justfile` and `.github/workflows/ci.yml`).
- **Gate Status:** Gate 3A (`nuka-cybersecurity`) initial `BLOCK` (`6` Medium / `4` Low) remediated -> Re-Audit `PASS` (0 open); post-hardening independent Gate 3 (`nuka-cybersecurity` + `nuka-ai-redteam-evals` + `nuka-compliance-licensing`) `PASS` (`G3-MED-01`/`G3-MED-02` tracked for F1A Step 2 `nuka-server` CSPRNG + tokenizer wiring). Gate 3B (`nuka-compliance-licensing`) `PASS` (`0` new external crates, `18/18` `cargo-deny` PASS). Gate 4 (`nuka-qa-testing`) `PASS` (`just ci-pre-push` exit `0`, `199/199` workspace Rust tests + `2/2` nightly + `26` OpenAPI diff + `11` router golden validator + `28` Py + `16` Flutter tests; `95.96%` `nuka-application`, `77.36%` `nuka-adapters-ai`, `83.23%` `nuka-ports`). Gate 5 synced via `check_code_docs_sync.py`.
- **Breaking Changes:** `LlmProvider::erase_slot` is now a required trait method across implementors (additive/internal workspace change in F1A Step 1).

## 2026-12-26 - F0 Closeout: OpenMetrics `GET /metrics` on Loopback `:8445` (`feat/f0-openmetrics`)

- **Requirements:** `RNF-13` (F0 observability `G4-PASS`), `RNF-05`, `RNF-16`, `RLEG-05`
- **Summary:**
  - Branched `feat/f0-openmetrics` from `develop` @ `97f3ac0` (Steps 1-6 merged; remote GH Actions Tier 1 CI run `51944581342` `success`; merged local branch `feat/f0-step6-openapi-freeze` deleted). Zero `Cargo.toml`/`Cargo.lock` changes.
  - `core/nuka-adapters-sqlcipher/`:
    - `src/pool.rs`: added lock-free `DualStoragePool::pending_writer_queue_depth(&self) -> usize`.
    - `src/admin_ops.rs`: added `StorageMetricsSnapshot` and `collect_storage_metrics(pool, tenant_id)` aggregating all 5 vault + ephemeral queues (`action_message_queue`, `ephem_action_message_queue`, `async_jobs_and_outbox`, `vault_confidential_jobs`, `ephem_async_jobs`) with pre-seeded canonical statuses (incl. `UNKNOWN_EXTERNAL_OUTCOME`, `DEAD_LETTER`) and `COALESCE(MAX(id), 0)` from `security_audit_logs` strictly scoped by `tenant_id = ?1`.
    - Added `tests/step6_metrics_storage_tdd.rs` (`3/3` tests). Total crate tests: `41` normal + `2` nightly, line coverage `87.37%`.
  - `core/nuka-server/`:
    - Added `src/http/metrics.rs` (`MetricsRegistry`, `tag_matched_route_middleware`, `metrics_http_middleware`, `handle_get_metrics`): OpenMetrics 1.0.0 exposition (`application/openmetrics-text; version=1.0.0; charset=utf-8`, trailing `# EOF\n`) on loopback-only `127.0.0.1:8445`, all 14 mandatory metric families from `docs/04_Ingenieria_Seguridad_y_QA.md` section 6.2, closed route/worker allowlists, zero PII/tenant leakage, non-finite float rejection, live `/proc/self/status` `VmRSS` and `/proc/meminfo` `MemAvailable`, hardened security headers, `503` RFC 9457 `ProblemDetails` on storage error.
    - Updated `src/http/{mod.rs, audit.rs, health.rs}` to wire `MetricsRegistry` on `AuditHttpState`, mount `GET /metrics`, and instrument HTTP requests.
    - Updated `src/openapi.rs` and regenerated `contracts/openapi.v1.json` (`/metrics` marked `F0`/`implemented`, additive `application/openmetrics-text` + `503` `ProblemDetails`, zero breaking diff vs `develop`).
    - Added `tests/step6_openmetrics_tdd.rs` (`2/2` tests) and updated `tests/step6_openapi_and_serve_tdd.rs`.
    - Total crate tests: `19/19` `sku-personal`, `20/20` `sku-b2b-f40`, `19/19` `sku-b2c-f4x`, line coverage `89.15%` (`http/metrics.rs` `91.37%`).
  - `scripts/check_server_rss.sh`: added `/metrics` HTTP 200 + `# EOF\n` verification alongside `/healthz` and `/readyz`. Empirical release idle `VmRSS = 16.69 MiB <= 192 MiB`.
  - Tracked open blockers (confirmed upstream-blocked on crates.io, compliant for F0-F3 non-commercial): `blk-89a688` (`medium`: `rusqlite 0.44.0` / `libsqlite3-sys 0.41.0` bundle `SQLCipher 4.21.0` / `SQLite 3.54.1`; waiting upstream bump to `sqlcipher-src 422.0.0` / `CVE-2026-119374`), `blk-780323` (`low`: `ort =2.0.0-rc.15` in `bins/nuka-tts-worker`; waiting `ort 2.0.0 GA` or Plan B Python `onnxruntime` UDS before F4.0 CRA).
- **Gate Status:** Gate 3A (`nuka-cybersecurity`) `PASS` (0 Critical, 0 High, 0 Medium; 4 Low non-blocking defense-in-depth notes; `gitleaks` 0 leaks; SQL clock lint clean). Gate 3B (`nuka-compliance-licensing`) `PASS` (`0` `Cargo.toml`/`Cargo.lock` changes, `18/18` `cargo-deny` PASS, OpenAPI non-breaking diff PASS, hygiene PASS). Gate 4 (`nuka-qa-testing`) `PASS`: `153/153` workspace Rust tests + `2/2` nightly + `26` OpenAPI diff tests, `just ci-pre-push` exit `0`, `16.69 MiB` idle RSS. Gate 5 synced via `check_code_docs_sync.py`.
- **Breaking Changes:** None (additive OpenMetrics `GET /metrics` route, `application/openmetrics-text` response, and `503` `ProblemDetails`).

## 2026-12-26 - Phase 0 Step 6: OpenAPI 3.1 Freeze, Multi-Language Parity & Clean `<= 192 MiB` RSS Build (`feat/f0-step6-openapi-freeze`)

- **Requirements:** `RF-23`, `RF-26`, `RNF-05`, `RNF-09`, `RNF-13`, `RNF-15`, `RNF-16`, `RLEG-05`, `RLEG-10`
- **Summary:**
  - Branched `feat/f0-step6-openapi-freeze` from `develop` @ `cd95e1a` (Steps 1-5 merged). Added `utoipa 6.0.0` (`MIT OR Apache-2.0`) to `core/nuka-server/Cargo.toml` (`18/18` `cargo-deny 0.22.3` PASS).
  - `core/nuka-server/`:
    - Added `src/openapi.rs` (`build_openapi_v1`, `openapi_v1_json`): frozen 37 API v1 paths / 49 strict schemas with `additionalProperties: false`, zero `/test/*` or `/v1/chat/completions`, zero floats in signed JCS payloads, body-only `/api/v1/rgpd/subjects/*`, and `bearer_paseto` on protected `/api/v1/*`.
    - Added `src/http/health.rs` (`GET /healthz`, `GET /readyz`, `build_server_router`, `validate_loopback_bind`, `serve_loopback`), `Command::Serve`, and `ExportTarget::Openapi`.
    - Hardened `write_json_atomic_0600` (`CSPRNG` temp suffix), `AuditHttpState::new_zeroizing`, and fail-closed `disable_core_dumps()` on Unix.
    - Added `tests/step6_openapi_and_serve_tdd.rs`.
  - Multi-language contract parity & CI gates:
    - Froze `contracts/openapi.v1.json` and added `scripts/check_openapi_diff.py` (`26` tests) + `scripts/check_server_rss.sh`.
    - Added `contracts/pydantic_models.py` (strict Pydantic v2 models; `28` Python parity/worker tests PASS).
    - Added `client_flutter/lib/core/api/api_v1_models.dart` (10 strict immutable Dart DTOs with `v == 1`, status/epoch bounds, unknown-key rejection, zero new pubspec deps) and `client_flutter/test/api_v1_contract_test.dart` (`16/16` Flutter tests PASS, `flutter analyze` 0 issues).
- **Gate Status:** Gate 3A (`nuka-cybersecurity`) & 3B (`nuka-compliance-licensing`) remediation & delta audits `PASS` (0 Critical, 0 High, 0 Medium; `18/18` `cargo-deny 0.22.3` PASS). Gate 4 (`nuka-qa-testing`) `PASS`: `148/148` workspace Rust tests + `2/2` nightly + `26` OpenAPI diff tests + `28` Python parity/worker tests + `16` Flutter tests (`nuka-server`: `17/17` `sku-personal`, `18/18` `sku-b2b-f40`, `17/17` `sku-b2c-f4x`, `88.80%` line cov); empirical release idle `VmRSS = 16.62 MiB <= 192 MiB`; `just ci-pre-push` exit `0`. Gate 5 synced via `check_code_docs_sync.py`.
- **Breaking Changes:** None (additive `serve` subcommand, `export openapi` target, `/healthz`, `/readyz`, and frozen `contracts/openapi.v1.json`).

## 2026-12-26 - Phase 0 Step 5: Chained Audit, DR Endpoints & `nuka-server` Admin CLI (`feat/f0-step5-audit-admin`)

- **Requirements:** `RF-04`, `RF-26`, `RF-27`, `RNF-05`, `RNF-07`, `RNF-09`, `RNF-12`, `RNF-13`, `RNF-15`, `RNF-16`, `RLEG-05`, `RLEG-10`, `RLEG-12`
- **Summary:**
  - Branched `feat/f0-step5-audit-admin` from `develop` @ `20e0434` (Steps 1-4 merged). Zero new external crates added in `Cargo.lock`.
  - `core/nuka-domain/src/revocation.rs`: added single-lock `RevocationCache::with_checked_read_guard` eliminating TOCTOU gap between revocation check and commit.
  - `core/nuka-adapters-sqlcipher/`:
    - Added `src/audit.rs`: serialized `append_typed_audit_event`, `verify_audit_chain` (`audit_key_epoch` monotonicity + seal-to-entry binding + post-`KEY_ROTATION` & `RETENTION_PURGE` continuity), cursor-paginated `list_audit_epoch_seals`, `insert_dr_restore_seal` (`<= restored_epoch_id + 16`), and `sign_latest_audit_checkpoint`/`verify_audit_checkpoint` with `tags::AUDIT_CKPT`.
    - Added `src/admin_ops.rs`: `init_vault_tenant`, `revoke_device_bip39`, `import_crl_bundle` (never downgrading already-`REVOKED` devices), `kill_switch_freeze` across all 5 action/async tables per DDL CHECKs, `restore_dr_vault` (validating NUKT + audit before header/ephemeral rewrite), `load_revocation_cache`, and `lookup_device_for_dr_ack` exposing `host_spki_confirmed` + `revoked_at IS NULL`.
    - Updated `src/reencrypt.rs`: automatic blind-index HMAC re-indexing for decryptable tables (`action_message_queue.sender_or_target_hmac`, `user_context_rules.target_hmac`) to `blind_key_version + 1` while retaining `BLIND_INDEX_LOOKUP_ONLY` (`<= 3 yr`) for irreversible HMACs, plus `O_NOFOLLOW`/non-symlink & `0600` checkpoint hardening (`blind_indexes_reindexed` in `ReencryptReport`).
    - Added `tests/step5_audit_dr_nightly_tdd.rs` including section 2.2 #3 (`nightly_concurrency_stress_10s_backup_checkpoint_and_rekey`) and #5 (`nightly_heavy_reencrypt_all_multi_blob_and_resume`) `#[ignore]` nightly stress tests.
  - `core/nuka-server/`:
    - Converted to `src/lib.rs` + thin `src/main.rs` (`RLIMIT_CORE = 0`, `RedactingJsonLayer`), `src/cli.rs`, `src/error.rs`, `src/seed.rs` (`open_strict_0600` with `O_NOFOLLOW` + `fstat` `0600` + `stdin` fallback, zero secrets in argv/env).
    - Added `src/admin.rs`: all 9 unified `nuka-server admin` subcommands operational, zero raw SQL, `restic` arg-injection validation + `--exclude nuka_ephemeral.db*` + `--exclude nuka_ephemeral.db.key`, atomic `0600` `.nukb` blob staging, ET 64.4.d EU AI Act `Reg. (UE) 2026/1744` + RGPD Art. 22 + bilingual ES/EN export, and accurate `sbom-info` with `symphonia-common =0.6.1`.
    - Added `src/http/{mod.rs, audit.rs}`: `GET /api/v1/audit/epochs`, `POST /api/v1/audit/dr-challenge`, `POST /api/v1/audit/dr-ack`, `PASETO v4.public`, single-lock `RevocationCache::with_checked_read_guard`, `Idempotency-Key` SHA-256 body binding, bounded RAM caps `1024`/`4096` -> `429`, `host_spki_confirmed` + `STRONGBOX|TEE|TPM2` allowlist, `sku-b2b-f40` `VERIFIED_OFFLINE_CRL` enforcement, `ES256` DER low-S `nuka-dr-ack-v1\0`, hardened headers on all responses, and RFC 9457 `application/problem+json`.
    - Added `tests/step5_admin_and_dr_http_tdd.rs`.
  - `justfile` & `.github/workflows/ci.yml`: added `nuka-infra-common` and `nuka-server` to `ci-pre-push` and Tier 1 CI; added `--run-ignored ignored-only` for section 2.2 #3 & #5 nightly stress tests to `ci-nightly`.
- **Gate Status:** Gate 3A (`nuka-cybersecurity`) initial `BLOCK` (`SEC-01`..`SEC-09`) remediated -> Re-Audit `PASS` (0 Critical, 0 High, 0 Medium; `gitleaks` 0 leaks). Gate 3B (`nuka-compliance-licensing`) initial `BLOCK` (`COMP-01`, `COMP-02`) remediated -> Re-Audit `PASS` (`18/18` `cargo-deny` PASS, `0` new crates in `Cargo.lock`, `0` banned deps). Gate 4 (`nuka-qa-testing`) `PASS`: `just ci-pre-push` exit `0`; `142/142` workspace Rust tests + `2/2` nightly section 2.2 stress tests PASS (`nuka-server`: `11/11` `sku-personal`, `12/12` `sku-b2b-f40`, `11/11` `sku-b2c-f4x`); line coverage: `nuka-domain` `92.99%`, `nuka-adapters-sqlcipher` `87.21%`, `nuka-server` `86.44%`, `nuka-infra-common` `83.67%`. Gate 5 synced via `check_code_docs_sync.py`.
- **Breaking Changes:** `core/nuka-server` restructured into `src/lib.rs` + thin `src/main.rs` with 9 operational `admin` subcommands and DR/audit HTTP routes.

## 2026-12-25 - Phase 0 Step 4: Dual SQLCipher Adapter (`feat/f0-step4-sqlcipher`)

- **Requirements:** `RF-09`, `RF-11`, `RF-13`, `RNF-05`, `RNF-07`, `RNF-12`, `RLEG-04`, `RLEG-05`
- **Summary:**
  - Implemented `core/nuka-adapters-sqlcipher/` (0 new crates, 0 `reqwest`/`ort`/`aws-lc-*`/`chrono`, `#![deny(unsafe_code)]` with `ffi.rs` as sole `#[allow(unsafe_code)]` module):
    - `migrations/0001_vault_schema.sql` (21 tables + 2 virtual tables with 3 `PARTITION KEY`s `tenant_id`, `namespace`, `owner_user_id` on `vec_rag_chunks`, 15 triggers, 22 indexes, `auto_vacuum = INCREMENTAL`, `user_version = 1`, FTS5 `secure-delete=1`, 0 SQL clock functions).
    - `migrations/0001_ephemeral_schema.sql` (6 tables + 2 virtual tables with 3 `PARTITION KEY`s on `ephem_vec_rag_chunks`, 4 triggers, 12 indexes, 0 cross-DB FKs, `expires_at NOT NULL`, FTS5 `secure-delete=1`, 0 SQL clock functions).
    - 12 modules under `src/`: `lib.rs`, `error.rs`, `ffi.rs` (`sqlite3_vec_init`, `soft_heap_limit64(96 MiB)`, `statvfs`), `pragmas.rs` (4-role `72,000 KiB` budget, `cipher_page_size = 16384`, `query_only` readers, `jiff` RFC 3339 UTC via `Clock`), `migrations.rs`, `vault_header.rs` (4-epoch `nuka-vault-hdr-v1\0`, `0600` atomic write + `fsync`), `vector_fts.rs` (`quantize_f32_to_i8_768`, 3-key `vec0` + FTS5, in-place `BEGIN IMMEDIATE` forensic rebuild with `Zeroizing<Vec<u8>>` + `wal_checkpoint(TRUNCATE)` + `incremental_vacuum(200)`), `nukt_store.rs` (`NuktFileStore`, anti-truncation watermark, 7-table Art. 17 replay), `rekey.rs` (copy-to-temp `sqlcipher_export`, orphan `-wal`/`-shm` cleanup, `{epoch, epoch+1}` boot probe, DR `1..=4096` probe, ephemeral 24h `rekey`), `reencrypt.rs` (Runbook 2 resumable `REENCRYPT_ALL`, `DiskSpaceProvider` budget, `NUKB` rotation, `BLIND_INDEX_LOOKUP_ONLY <= 3 yr`, `KEY_ROTATION` seal sentinel `0`), `pool.rs` (`DualStoragePool` `RwLock` barrier + 2-queue `mpsc` writer actor, Online Backup API, persistent `0600` sibling `.key` for ephemeral), and `repositories.rs` (`SqlCipherVaultRepo`, `SqlCipherEphemeralRepo`, `SqlCipherVectorStore`, `SqlCipherAuditRepo`).
    - 5 deterministic integration test suites + `common/mod.rs` + `error.rs` unit test: `step4_schema_invariants_tdd.rs`, `step4_forensic_vec_fts_tdd.rs`, `step4_pool_rekey_dr_tdd.rs`, `step4_reencrypt_nukt_ports_tdd.rs`, `step4_pool_repos_errors_tdd.rs`.
    - Post-`0dde332` polish: `pool.rs::rekey_ephemeral` error recovery, `DualStoragePool::Drop` full-queue shutdown deadlock fix (`Option<mpsc::Sender>` dropped before `join`), cleaned `rekey.rs:410` and `test_project_memory.py:276`, and added `.gitleaksignore` with only the 2 exact historical false-positive fingerprints (`gitleaks detect --no-banner --redact` 0 leaks).
  - Updated `core/nuka-infra-common/src/crypto/nukt.rs`: added `NuktLedger::verify_and_read_records` and `NuktLedger::from_verified_bytes` preserving exact raw bytes, nonces, `record_count`, `head_hash`, and per-record `blind_key_version`.
  - Empirical finding: `sqlite-vec 0.1.9` lacks `xRename` (`/* xRename */ 0`, upstream issue #43), so forensic `vec0` purge uses in-place `BEGIN IMMEDIATE ... COMMIT` with `Zeroizing<Vec<u8>>` RAM staging instead of `ALTER TABLE ... RENAME TO`.
  - Follow-ups noted: exclude `nuka_ephemeral.db.key` alongside `nuka_ephemeral.db*` in `restic` backups (`nuka-devsecops-infra`); blind-index HMAC re-indexing in `nuka-server admin reencrypt` (`nuka-rust-core`); existing `blk-89a688` (`SQLCipher 4.21.0` -> `4.22.0`).
- **Gate Status:** Gate 3 initial `BLOCK` (`SEC-01`..`SEC-08`, `COMP-01`) remediated -> Re-Audit & Delta Audit `PASS` (0 Critical, 0 High, 0 Medium; `18/18` `cargo-deny` PASS; `gitleaks` 0 leaks; 0 forbidden chars; 0 production `unwrap`/`expect`). Gate 4 `PASS`: `nuka-adapters-sqlcipher` `31/31` tests, `87.76%` line coverage (`3027/3449` lines); `nuka-infra-common` `44/44` tests, `83.67%` line coverage; `123/123` workspace Rust tests passing (`31` sqlcipher, `44` infra-common, `47` core, `1` server); full `just ci-pre-push` exit `0` (`ci-pre-push: PASS`). Gate 5 synced via `check_code_docs_sync.py`.
- **Breaking Changes:** None (new Step 4 implementation; uncommitted pending user review).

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
