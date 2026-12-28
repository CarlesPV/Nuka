# Spike Day-1 Gates, Phase Milestones (F0-F4.0), 6-Gate Workflow, and ADRs

## Spike Day-1 Blocking Gates (`5/5 PASS` - `2026-12-25`)

Phase 0 executed and passed all empirical checks before opening F1A (details in `docs/codebase/SPIKE_LOG.md`):

1. **SQLCipher + `sqlite-vec` + `ring` Linkage (`PASS` w/ `blk-89a688`):** `rusqlite 0.44.0` (`bundled-sqlcipher-vendored-openssl`, `SQLCipher 4.21.0 community`, `SQLite 3.54.1`; target `4.22.0 / 3.55.0` patching `CVE-2026-119374` tracked in `blk-89a688`) + `sqlite-vec 0.1.9` (`xRename = 0`, 3-key `vec0 int8[768]`) + `rustls 0.23.49` (`ring`, `0 aws-lc-*`) + `auto_vacuum = INCREMENTAL`, `temp_store = MEMORY`, `soft_heap_limit64(96 MiB)`.
2. **VRAM + SSM Canary Bleed + Jinja Audit (`PASS`):** `Qwen3.5-4B Q4_K_M` + `mmproj-Q8_0` (`llama.cpp 1.2.0-dev+26d4e03` CUDA) peaks at `4137 MiB` (`-c 4096`) and `4253 MiB` (`-c 8192`, `<= 5.2 GB`). Exact erase contract: `erase_ok_mode = body_model` (`{"model": "qwen3.5-4b"}`) requiring `0500 --slot-save-path`; `canary_leaked = false`. Fallback `[gemma4-e4b-alt]` not needed. Jinja template audited and pinned.
3. **Docling Zero-PyTorch Check (`FALLBACK_ACTIVATED`):** `docling-slim` extras pull `opencv-python*` (FFmpeg), `scipy` (LGPL `libquadmath`), and `pillow==13.0.0` (`CVE-2026-137940`). Clean fallback activated in `workers/doc_ingest_worker_py`: **`pypdfium2`, `onnxruntime`, `charset-normalizer`, `numpy`, `pyclipper`, `pydantic`, `shapely`** (`0 torch`, `0 CVEs`, `0 LGPL`, `0 FFmpeg`).
4. **Initial `models.lock.json` (`PASS_SPIKE_PINNED`):** **`28` entries / `8` pinned** (3 Spike model/template artifacts + **`5` `prompts/*.txt`** templates; `20` pending download for later phases).
5. **WSL2 `Ubuntu 26.04.1 LTS` Sandbox (`PASS`):** `bwrap 0.11.1`, `unshare -r -n`, `cgroup2fs`, `systemd` PID 1, `ulimit -l = 65536`.

## ADR Amendment Protocol

- `ADR-001`..`ADR-010` are frozen baseline decisions.
- When empirical evidence requires changing an ADR (e.g., `docling-slim` fallback, `vec0` in-place rebuild for `xRename = 0`, `body_model` + `0500 --slot-save-path`), submit a short ADR amendment note specifying: affected ADR + req IDs, empirical trigger, security/license impact (`nuka-cybersecurity` / `nuka-compliance-licensing`), and doc sync target (`docs/codebase/INVARIANTS.md` / `CHANGE_LOG.md`).
- Never silently diverge from an ADR in code.

## Phase Roadmap (F0-F4.0, Solo-Dev 10-15 h/wk)

| Phase | Core Deliverables | Exit Gate Highlights |
| :--- | :--- | :--- |
| **F0 - Foundations (`DONE`)** | 6 acyclic steps: WSL2 `Ubuntu 26.04 LTS` + AppArmor `bwrap` + Spike Day 1 (`5/5 PASS`); Git/monorepo (15 crates, 3 `.venv`, Flutter `3.50.4`, evals, GH Actions `ubuntu:26.04`); `nuka-domain`/`nuka-ports`/`nuka-infra-common`; `nuka-adapters-sqlcipher` (`21+6` tables); chained audit + `nuka-server admin` (`+ export openapi`) + 5 real SQLCipher tests; frozen `contracts/openapi.v1.json`. | `nuka-server` `16.69 MiB` RSS (`<= 192 MiB`), `0 ort`, `0 aws-lc-*`, `18/18` `cargo-deny`. |
| **F1A - Text + Nuka (Step 1 `DONE`)** | Step 1 done: `nuka-adapters-ai`, `ContextBudget`, Router L0-L1, `5` pinned `prompts/*.txt`, `router_golden_es_en.jsonl` (`150/150`). Remaining: Taint Spillover (`ABORTED_CRASH`), Layer-1/2 memory, Fork Clean, Flutter chat + `NukaMascotPainter`, `RwLock` revoke, incremental Garak (`:8081/v1`). | `router_golden_es_en.jsonl >= 95%`, Garak `<= 5%`, `<= 192 MiB RSS`. |
| **F1B - RAG + Dual MCP + L3** | `pack-personal`, `pack-search`, `nuka-adapters-mcp` Class A (`bwrap`+AppArmor+`seccomp`+cgroup v2), 3 async queues (`DEAD_LETTER`), `RRF k=60`, HITL L3 (`APPROVE_EDITED` 422, `reconcile`), `SafeHttpClient` 6 profiles, `run_redteam_wsl_airgap.sh` (`nightly-fast` 40 probes), 4 `cargo-fuzz` targets. | `Recall@5 >= 0.88`, DeepEval `Faithfulness >= 0.90`, Promptfoo `0` critical / `ASR <= 5%`. |
| **F1C-core - PTT Voice (MVP)** | `whisper.cpp` (`whisper-small` CPU chunked), `nuka-tts-worker` (`kokoro-v1.0.onnx` ES/EN), `Silero VAD` 16 KB ELF, barge-in `< 250 ms`, AI Act Art. 50(1)/(5) notices. | `WER <= 12%` ES/EN (Common Voice/VoxPopuli CC0), `nuka-server <= 192 MiB RSS`. |
| **F1D-hardening - Pre-B2B** | G2P ES (`>= 150` phrases `PER <= 2%`), Promptfoo `pre-release` (80 probes), PyRIT multi-turn ES/EN (`<= 5%`), +2 binary fuzzers (6 total), `cargo-mutants` on `nuka-domain` (`>= 75%`). | Zero high/critical red-team gaps; mutation threshold met. |
| **F2 - Pro Secretary** | Dual MCP Class B (`streamable_http_broker`), batch meetings (`symphonia` + `whisper-large-v3-turbo` CPU 8 GB), optional diarization (`diarization_enabled = 0`), `GLiNER2` NER (`F1 >= 92%`), `INQUIRY`, proactive briefings, optional `tier:cloud_byo` (`S`), `Hypothesis`, DPIA/RAT/DPO. | `WER <= 10%`, `DER <= 15%` (if enabled), ARSOLP TLS body verified, consent withdraw tested. |
| **F3 - Domotics + OCR + Hub** | `doc_ingest_worker_py` (`CER <= 5%`), `pack-domotics` (HA `:8123` + Wyoming + `microWakeWord`), `nuka-gpu-gateway :8444` mTLS, `prod-hub-linux` + `prod-worker-gpu` (`systemd-pcrlock` + `fwupd`), DR drill (`RTO < 30 min`, `RPO <= 24 h`). | Failover `< 3 s` warm / `< 6 s` cold; offline L2 `<= 500 ms`; 0 public ports. |
| **F4.0 - B2B Single-Tenant SME** | `sku-b2b-f40` (no `pack-domotics`), `nuka-infra-common --all-features` (`c2pa`, `ota`, `otel`), `ort 2.0.0` GA, `AudioSeal`, `pack-corporate` (BYO-OAuth, Jira v3 S, Qdrant S), RBAC 4 roles (`DPO=AUDITOR`, multi-`OWNER`), TUF `2-of-3` YubiKeys, `:8446 REMOTE_ES256`, `restic` 30 d `RPO <= 1 h`, Tiers `Launch`/`Enterprise`. | Mandatory external crypto audit + pentest (0 Critical/High), CRA 10-yr tech file, dry-run Runbook 4. |
| **F4.x - Deferred B2C** | Commercial B2C `pack-domotics`, Art. 8 minors (`>= 14`), CRA Class I B2C, legal EAA `Dir. 2019/882`. | Out of v5.4.0 active scope. |

## 6-Gate Hybrid Workflow (Strict Separation of Duties)

No agent may audit or sign off its own implementation:

- **Gate 0 - Contract & Traceability:** `nuka-architect-orchestrator` (IDs, ADRs, DAG, traits, API/WSS/DDL contracts).
- **Gate 1 - TDD Red:** `nuka-qa-testing` (deterministic failing tests using `trait Clock`, 0 network, happy/edge/negative security).
- **Gate 2 - Specialist Implementation:** Domain owner (`nuka-rust-core`, `nuka-crypto-storage`, `nuka-ai-python-voice`, `nuka-flutter-client`, `nuka-ux-design-system`, or `nuka-devsecops-infra`).
- **Gate 3 - Security & Compliance Audit:** `nuka-cybersecurity` + `nuka-compliance-licensing` (OWASP 4x10, 6 barriers, SSRF/L3, licenses, RGPD/AI Act/CRA).
- **Gate 4 - QA & Red-Team Verification:** `nuka-qa-testing` + `nuka-ai-redteam-evals` (for AI/prompts/MCP: coverage, fuzz, mutants, air-gap probes).
- **Gate 5 - AI-First Codebase Docs Sync:** `nuka-code-docs` (`docs/codebase/` module maps, invariants, traceability, changelog).

## ADR Index (`ADR-001`..`ADR-010`)

| ADR | Decision Summary |
| :--- | :--- |
| `ADR-001` | 15-crate hexagonal Rust workspace (`9 core/` + `4 packs/` + `2 bins/`), 24 traits, `nuka-server admin`, `#![forbid(unsafe_code)]`, `rustc 1.100.1`/MSRV `1.92`, `global-min-publish-age = "7 days"`, `0 aws-lc-*`, 100% Linux LTS backend, Win11 Flutter client only. |
| `ADR-002` | `llama-server` Router Mode with 4 separate preset files (`config/llama_presets.ini`, `_moe.ini`, `_b2b.ini`, `evals/llama_presets_redteam.ini`), `ContextBudget` (`-c 4096`/`-c 8192`), isolated VLM, `RRF k=60`, `tier:cloud_byo` default OFF EU ZDR. |
| `ADR-003` | Dual SQLCipher (`rusqlite >= 0.44.0`, `SQLCipher >= 4.21.0 (4.21.0 bundled / 4.22.0 estable)`, `sqlite-vec 0.1.9`, `user_version = 1`, `auto_vacuum = INCREMENTAL`, `soft_heap_limit64(96 MiB)`, `<= 192 MiB RSS`, copy-to-temp `rekey` `{epoch, epoch+1}`, 21+6 tables, `PK(tenant_id, epoch_id)` sentinel `0`, `DEAD_LETTER`, `RECONCILED_NOT_EXECUTED`, single-tenant B2B). |
| `ADR-004` | ES/EN core + `LanguagePack` (ISO 639-1), CPU STT on 8 GB personal (GPU STT B2B `>= 16-24 GB` only), `microWakeWord` (`Apache-2.0`), `rubato`, `nuka-tts-worker` (`ort` -> GA), `AudioSeal` overlap-add. |
| `ADR-005` | `SafeHttpClient` (`http-client`) 6 profiles with IP pinning & full IPv4/IPv6 SSRF blocks, Linux kernel sandbox (`bwrap`+AppArmor+`seccomp`+cgroup v2) from F1B, WSL2 `unshare -r -n` red-team, external BYO `SearXNG`/`Valkey`. |
| `ADR-006` | `ES256` DER low-S, big-endian `STREAM`/`NUKT`/AAD, unified `nuka-<domain>-v1\0` tags, decoupled `app_aead_kek`, `server_confirm_otp` 8-digit, Refresh `30 d`, JCS 0-float schemas, `dr-ack <= restored + 16`, `RwLock`, TUF `2-of-3` YubiKeys + `crl_signer_ed25519`. |
| `ADR-007` | Native Flutter (Android 11+/12+, Win11 24H2+ Authenticode F4.0; Apple DDL enums gated off), `tokens.json`/`nuka_tokens.dart` parity, OFL fonts, encrypted offline cache, `FLAG_SECURE`, `NukaMascotPainter` 0 EUR, `UnifiedPush/ntfy`. |
| `ADR-008` | 3 Python workers (`pyproject.toml` + `uv.lock` + `uv sync --locked --no-dev`), Linux kernel sandbox, `doc_ingest` `max_tasks_per_child = 1` on `tmpfs 4G`, `media_batch` `diarization_enabled = 0`, `pickletools.genops()` 0-5 + numeric `.npy`/`.npz`, MPL-2.0 allowlist (`certifi`, `tqdm`, `pathspec`). |
| `ADR-009` | Public noncommercial repo (`PolyForm NC 1.0.0`, no external PRs, branding `All Rights Reserved`), B2B `sku-b2b-f40` single-tenant SME (no `pack-domotics`), CRA/AI Act/PLD/EAA, RBAC 4 roles (`DPO=AUDITOR`, multi-`OWNER`), 100% BYO-OAuth, `Ubuntu 26.04 LTS`, `Launch`/`Enterprise` tiers. |
| `ADR-010` | Dual MCP (Class A `stdio_sandboxed` + Class B `streamable_http_broker` OAuth 2.1 PKCE S256 / RFC 9728/8414/8707), `RedactingJsonLayer` + `Redacted<T>` + `:8445 /metrics` + optional `otel`, `restic` (`14 d` personal / `30 d` B2B + tombstone replay, no indefinite WORM). |
