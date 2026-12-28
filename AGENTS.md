---
description: Global workspace rules for Nuka (v5.4.0) - architecture invariants, security/license bans, TDD discipline, 6-Gate workflow, and specialist skill routing.
---

# Nuka Workspace Rules (`AGENTS.md`)

**Project:** Nuka (v5.4.0, `F1A Step 1 + pre-Step-2 hardening DONE` on `develop`, Day-1 Spike `5/5 PASS`, `F0 DONE`).
**Copyright & IP:** `Copyright 2026 Carles Peiró (@CarlesPV)` - `PolyForm Noncommercial 1.0.0` (F0-F3 pre-commercial, 0 monetization, closed to external PRs); brand/mascot assets (`assets/branding_v3/`, `design/`) are **All Rights Reserved**.
**Source of Truth:** `docs/01_Documento_Base.md`, `docs/02_Documento_de_Requisitos.md`, `docs/03_Documento_de_Arquitectura.md`, `docs/04_Ingenieria_Seguridad_y_QA.md`, `design/DESIGN_SYSTEM.md`, `NOTICE`, `SECURITY.md`.
**Dev & QA Workflow Guide:** `docs/guides/google_ai_pro_workflow.md` (optional dev-only Google AI Pro hybrid workflow: Drive `Nuka_Dev_Synthetic/`, guided Colab ONNX/raw-evals, env-only `GEMINI_API_KEY` in `evals/generators/`, Deep Research Web-only; strictly forbidden in production/`tier:cloud_byo` or on real PII, secrets, or `All Rights Reserved` assets).

---

## 1. Non-Negotiable Global Invariants

1. **Zero Secrets, PII, or Unsafe Artifacts:** Never commit, log, or write private keys, dev API keys (e.g., `GEMINI_API_KEY`), BIP-39 seeds, PASETO/Bearer tokens, `vault_header.json`, `tombstones_ledger.enc`, `*.db`, real private IPs, personal emails, or unsafe serialization files (`.pkl`, `.pt`, `.ckpt`, `.joblib`, `.h5`, `.hdf5`, `.keras`, `.dill`, `.cloudpickle`, `.mar`).
2. **Strict Licensing Hygiene (Zero Viral Copyleft):**
   - **Banned:** `AGPL`, `GPL`, static `LGPL`, `CC-BY-NC`, `CC-BY-SA`, `CC-BY` (e.g., `parakeet`), `aws-lc-sys`, `aws-lc-fips-sys`, `aws-lc-rs`, `PyTorch`, `torchcodec`, `soundfile`/`libsndfile`, `PyMuPDF`, `EasyOCR`, `chardet`, `openWakeWord`, `espeak-ng`, `libswresample`/`libav*`/`libx264`/`libx265`.
   - **Allowed `MPL-2.0 §3.2` exact allowlist only:** Rust `13 symphonia-*` crates pinned `=0.6.1` (`default-features = false`); Python `certifi`, `tqdm`, `pathspec`.
   - **External BYO (excluded from commercial SBOM):** `SearXNG` (`AGPL-3.0`) + `Valkey` (`BSD-3-Clause`), and dev-only `evals/` / `tools/`.
3. **Repository & UI Hygiene:** Zero `U+2014` (em-dash), zero `U+2013` (en-dash), zero `U+2713` (check mark), and zero emojis in `docs/`, `design/`, `assets/`, UI strings (`client_flutter/lib/l10n/`), and root legal files. Use standard `-` and minimal SVG icons (`assets/branding_v3/ui_icons/`). Target `WCAG 2.2 AA/AAA`, `EAA (Dir. 2019/882)` / `EN 301 549`, TalkBack/NVDA semantics, and adaptive Material 3 layouts across handheld and desktop.
4. **Rust & Deterministic Engineering:**
   - Backend is **100% Linux LTS** (`Ubuntu Server 26.04 LTS` / WSL2). Windows 11 `24H2+` is strictly the native Flutter desktop client (plus optional dev Vulkan `llama-server` on `dev-laptop-8845hs`).
   - `#![forbid(unsafe_code)]` across pure core crates. `edition = "2024"`, `rustc 1.100.1`, MSRV `1.92`, `[registry] global-min-publish-age = "7 days"`.
   - **Mandatory TDD & Determinism:** All time access uses `nuka_ports::Clock` (zero direct `Utc::now()`, `Local::now()`, `Timestamp::now()`, `Zoned::now()`, `SystemTime::now()`, `Instant::now()` outside `SystemClock`; prefer `jiff` over `chrono`; zero SQL clock functions in DDL/queries). Zero network calls in unit/integration tests.
5. **Security & AI Invariants:**
   - All cryptographic tags/AAD/signatures follow `nuka-<domain>-v1\0`. `app_aead_kek` is strictly decoupled from `sqlcipher_key_epoch`. JCS (RFC 8785) forbids `float`.
   - `nuka-server` keeps `<= 192 MiB RSS` idle, `0 bytes ort`, `0 aws-lc-*`, `RedactingJsonLayer` + `Redacted<T>`, and strips 100% of `<think>...</think>` before persistence or UI.
   - All external/MCP/third-party content sets `is_tainted = 1` monotonically and traverses Barrier 1. Never auto-retry L3 actions (`UNKNOWN_EXTERNAL_OUTCOME` requires hardware `ES256` reconciliation).
6. **Git Branching & Release Hygiene:** Perform daily development on `develop` (or short-lived `feat/*` branches into `develop`). Never commit or push directly to `main` (promote from `develop` via Pull Request using a merge commit only). Author commits with the GitHub `noreply` email, keep generated `.docx` deliverables in `docs_oficiales/` out of Git (publish as GitHub Release assets only), and never force-push or delete protected refs (`main`, `develop`, `v*`).
7. **Live Operational Memory & Multi-Agent Coordination:**
   - Live operational state lives in gitignored `.agents/state/` (never commit; never store secrets/PII), injected automatically at `SessionStart` (`<= 600` tokens).
   - Before editing shared modules in parallel chats, check the `SessionStart` briefing / `.agents/state/STATUS.md` and use `python .agents/scripts/project_memory.py` (`claim`, `blocker`, `release`/`handoff`) so parallel agents avoid silent collisions.

---

## 2. Mandatory 6-Gate Hybrid Workflow

Every non-trivial feature or change must pass these 6 gates in order. **No agent may audit or sign off its own implementation:**

1. **Gate 0 - Contract & Traceability (`nuka-architect-orchestrator`):** Map `RF`/`RNF`/`RLEG`/`RHW` IDs, ADRs, crate boundaries, traits, API/WSS/DDL contracts, and acceptance criteria.
2. **Gate 1 - TDD Red (`nuka-qa-testing`):** Author deterministic failing tests (`trait Clock`, 0 network) covering happy path, edge cases, and negative security cases before writing production code.
3. **Gate 2 - Specialist Implementation:** Delegate coding to the domain owner skill (`nuka-rust-core`, `nuka-crypto-storage`, `nuka-ai-python-voice`, `nuka-flutter-client`, `nuka-ux-design-system`, or `nuka-devsecops-infra`).
4. **Gate 3 - Security & Compliance Audit (`nuka-cybersecurity` + `nuka-compliance-licensing`):** Independent review against OWASP 4x10, 6 anti-IPI barriers, SSRF/L3 invariants, secrets, license allowlist, and RGPD/AI Act/CRA rules.
5. **Gate 4 - QA & Red-Team Verification (`nuka-qa-testing` + `nuka-ai-redteam-evals` for AI/prompts/MCP):** Verify coverage thresholds, lints, `openapi-diff`, fuzzing/mutants, performance budgets, and air-gap adversarial probes.
6. **Gate 5 - AI-First Codebase Docs Sync (`nuka-code-docs`):** Update Markdown living documentation under `docs/codebase/` (module maps, invariants, traceability matrix, change log).

---

## 3. Specialist Skill & Subagent Routing

Activate skills on demand (progressive disclosure) and route subagents to optimize quality and token cost:

| Skill (`.agents/skills/<name>`) | Domain Ownership | Active Phase | Default Subagent Model |
|---|---|---|---|
| `nuka-architect-orchestrator` | 62 reqs, ADRs, 15-crate DAG, 24 traits, Gate 0 & sign-off | F0-F4.0 | `Gemini Neon (High)` |
| `nuka-rust-core` | Hexagonal Rust workspace (`core/`, `packs/`, `nuka-server`, MCP, API/WSS) | F0-F4.0 | `Gemini Helium (High)` |
| `nuka-crypto-storage` | BIP-39, HKDF, AES-GCM/STREAM, ES256/JCS, PASETO, SQLCipher dual-DB, NUKT | F0-F4.0 | `Gemini Neon (High)` / `Helium (High)` |
| `nuka-devsecops-infra` | WSL2/Ubuntu 26.04, `bwrap`/AppArmor/`seccomp`/cgroup v2, CI 4-tier, `justfile`, `restic`, WG | F0-F4.0 | `Gemini Helium (High)` |
| `nuka-cybersecurity` | STRIDE, OWASP LLM/ASI/MCP/API, 6 anti-IPI barriers, SSRF, L3 audit, DAST | F0-F4.0 | `Gemini Neon (High)` / `Helium (High)` |
| `nuka-qa-testing` | TDD 70/20/10, `nextest`, `proptest`, `llvm-cov`, `cargo-fuzz`, `cargo-mutants`, E2E | F0-F4.0 | `Gemini Helium (High/Medium)` |
| `nuka-compliance-licensing` | `PolyForm NC`, `MPL-2.0` allowlist, `deny.toml`, `NOTICE`, RGPD, AI Act, CRA, PLD | F0-F4.0 | `Gemini Helium (High/Medium)` |
| `nuka-code-docs` | Living AI-readable Markdown registry (`docs/codebase/`), traceability, drift detection | F0-F4.0 | `Gemini Helium (Medium)` |
| `nuka-project-memory` | Live operational memory (`.agents/state/`), scope claims, blockers, handoffs, parallel chats | F0-F4.0 | `Gemini Helium (Medium)` |
| `nuka-ai-python-voice` | `llama-server`, RAG, 3 Python workers (`uv`), `whisper.cpp`, `nuka-tts-worker` (`ort`), Audio | Spike-F4.0 | `Gemini Helium (High)` |
| `nuka-flutter-client` | `client_flutter/` (`Flutter 3.50.4`/`Dart 3.14.4`/`flutter_riverpod ^3.5.0`, Android 11+/12+, Win11 `24H2+`), SPKI pin, KeyStore/CNG, `Silero VAD` FFI, EAA/`WCAG 2.2`, adaptive layouts | F0 (scaffold)-F4.0 | `Gemini Helium (High/Medium)` |
| `nuka-ux-design-system` | `DESIGN_SYSTEM.md`, `tokens.json`/`nuka_tokens.dart` parity, `WCAG 2.2 AA/AAA`, `EAA`/`EN 301 549`, EU legal UX, Mascot, Copy | F1A-F4.0 | `Gemini Helium (Medium)` |
| `nuka-ai-redteam-evals` | `evals/` air-gap `unshare` 3-port harness, Promptfoo, Garak, PyRIT, DeepEval, CC0 evals | F0 (scaffold)-F4.0 | `Gemini Helium (High)` |
| `docx-generator` | Formal Microsoft Word (`.docx`) deliverables in `docs_oficiales/` | All | `Gemini Helium (Medium)` |

*Deferred Wave 2 skills (do not create until entering phase): `nuka-domotics-iot` (F3) and `nuka-release-b2b-ops` (F4.0).*
