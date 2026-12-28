# Nuka v5.4.0 Requirements Matrix (62 Requirements)

Source of truth: `docs/02_Documento_de_Requisitos.md` (`DOC-REQ-002`, v5.4.0, frozen pending Spike Day 1).

## Counts

- **RF (Functional):** `RF-01` to `RF-27` (**27**)
- **RNF (Non-Functional):** `RNF-01` to `RNF-18` (**18**)
- **RLEG (Legal, Privacy, Compliance, Stores):** `RLEG-01` to `RLEG-13` (**13**)
- **RHW (Hardware, OS, Languages, Push):** `RHW-01` to `RHW-04` (**4**)
- **Total:** **62 atomic requirements** (zero orphans, zero phase mismatches).

MoSCoW legend: `M` = Must (blocking in target phase), `S` = Should, `W` = Won't now (deferred to F4.x B2C).

## Functional Requirements (RF-01..RF-27)

| ID | Summary | MoSCoW | Target Phase |
| :--- | :--- | :--- | :--- |
| `RF-01` | Cascaded intent routing, deterministic `ContextBudget` (`-c 4096`/`-c 8192`), local auto-escalation, optional `tier:cloud_byo` (`daily_spend_cap_eur = 0.00`, EU ZDR allowlist) | M (S: `cloud_byo` F2) | F1A / F2 (`cloud_byo`) |
| `RF-02` | Multi-engine abstraction, Router Mode, 4 separate preset files, Spike Day-1 SSM gate, Jinja GGUF audit, `--api-key-file`, `cache-ram = 0`, fail-closed `action=erase` | M | F1A |
| `RF-03` | Capability Pack registry (compile-time SKU vs runtime tenant toggle), Dual MCP `ADR-010` (Class A `stdio_sandboxed`, Class B `streamable_http_broker`) | M | F1B / F2 / F4.0 |
| `RF-04` | Multi-step tool execution (`max_tool_steps <= 6`), L0-L3 checks, anti-loop quotas (`ASI08`/`ASI10`), Linux `cgroup v2` limits, `< 100 ms` kill-switch | M | F1B |
| `RF-05` | Text & API-controlled reasoning (`enable_thinking`, `reasoning-budget = 1024`, strip `<think>`), `Gemma 4 E4B` fallback, `Gemma 4 26B-A4B` MoE, B2B multi-slot, optional `cloud_byo` | M (S: `cloud_byo` F2) | F1A / F2 (`cloud_byo`) |
| `RF-06` | PTT voice (`Silero VAD`, `whisper-small` CPU chunked, `rubato`, `nuka-tts-worker` `kokoro-v1.0.onnx` ES/EN, G2P ES `PER <= 2%`, F4.0 `AudioSeal` + C2PA, `LanguagePack`) | M | F1C-core / F1D / F4.0 |
| `RF-07` | Batch meeting transcription (`whisper-large-v3-turbo` CPU on 8 GB / GPU B2B `>= 16-24 GB`, `symphonia 0.6.1`, optional diarization `diarization_enabled = 0`, consent withdraw) | M | F2 / F3 / F4.0 |
| `RF-08` | Local Vision/OCR (`doc_ingest_worker_py` `docling-slim[convert-core,format-pdf,feat-ocr-rapidocr-onnx]` `0 torch`, fallback `docling-parse`/`RapidOCR`/`pypdfium2`, `CER <= 5%`, isolated VLM `tools = []`) | M | F3 |
| `RF-09` | 3 segregated async queues (`async_jobs_and_outbox`, `vault_confidential_jobs`, `ephem_async_jobs`), lease `90 s`/hb `30 s`, backoff `30/120/600 s`, `max_attempts = 3`, `DEAD_LETTER` | M | F1B |
| `RF-10` | Layer-1 session memory, fail-closed Taint Spillover (`spillover_state` incl. `ABORTED_CRASH`), `CONFIDENTIAL` freeze, compaction `> 75%`, Fork Clean Context (0 summary) | M | F1A |
| `RF-11` | Layer-2 selective personal memory in quarantine (`CHECK (is_tainted = 0)`, `user_verified = 0`, `confidence_bps INTEGER`) | M | F1A |
| `RF-12` | "What Nuka knows about me" UI: list/confirm/edit/delete Layer-2 memories in `<= 500 ms` with `PRAGMA secure_delete = ON` | M | F1A |
| `RF-13` | Layer-3 encrypted hybrid RAG (`<= 256` tok, 15% overlap, `Qwen3-Embedding-0.6B` MRL `768d` `vec_int8()`, `FTS5`, `RRF k = 60`, `bge-reranker-v2-m3`, `ScopedUserCtx`, DeepEval) | M (S: Qdrant F4.0) | F1B / F4.0 |
| `RF-14` | Optional B2B `MailProvider` (M365 Graph / Gmail REST / Nextcloud, 0 IMAP, 100% BYO-OAuth) and `Jira Cloud REST API v3` (`pack-corporate`) | M (S: Jira F4.0) | F4.0 (B2B) |
| `RF-15` | `CalendarProvider` (`pack-personal`, CalDAV priority, BYO-OAuth Google Calendar, `.ics <= 2 MB` RFC 5545 sandboxed without auto-fetch) | M | F1B / F2 (EIPD) / F4.0 |
| `RF-16` | `SearchProvider` (`pack-search`, `search.query`, Rust PII scrubber F1B + NER F2, BYO `SearXNG` + `Valkey`, blocked autonomously under `TAINTED`) | M | F1B / F2 |
| `RF-17` | Verifiable HITL L3 inbox (`canonical_args`, Punycode/RFC 7396 diff, `APPROVE_EDITED` HTTP 422, `ES256` DER low-S, `INQUIRY`, lease `EXECUTING_L3`, `UNKNOWN_EXTERNAL_OUTCOME`, `reconcile`) | M | F1B (L3) / F2 (`INQUIRY`) |
| `RF-18` | Proactive automations separating clean vs `TERCEROS`, IANA TZ + DST, max 3/day, digital disconnection windows (Art. 88) | M | F2 / F4.0 (Art. 88) |
| `RF-19` | `SmartHomeBridge` (local Home Assistant `:8123`, strict L2 whitelist, `climate 16-28 C`, locks/alarms/covers/cameras excluded) | M (W: B2C F4.x) | F3 / F4.x |
| `RF-20` | Smart TV, lights, and scene control via voice/text (`<= 500 ms` LAN) | M (W: B2C F4.x) | F3 / F4.x |
| `RF-21` | Offline LAN TTS output via Wyoming/ESPHome (max 4 concurrent satellites with `rubato`, no Cast) | M (W: B2C F4.x) | F3 / F4.x |
| `RF-22` | Hands-free Wyoming voice input + `microWakeWord` (`Apache-2.0`), physical mute/LED/guest mode | S (W: B2C F4.x) | F3 / F4.x |
| `RF-23` | Native Flutter app (Android 11+ min / 12+ dev; Win11 24H2+ client), ES/EN `.arb`, OFL fonts, encrypted offline cache, `FLAG_SECURE`, `allowBackup=false`, QR/SAS/OTP, AST MD | M (S: WCAG F4.0; W: EAA F4.x) | F1A / F1B / F1C-core / F4.0 / F4.x |
| `RF-24` | Self-contained Nuka mascot (`CustomPainter`, 60/120 Hz, 9 states + 2 overlays, `reducedMotion`, `"Hola, Shiny"` Easter egg, 0 EUR) | M (S: a11y F4.0) | F1A / F1B / F1C-core / F4.0 |
| `RF-25` | Modular rules, packs, and policies management (`limit = 50`/`max = 100`, `<= 64` rules, deterministic tie-break, `Idempotency-Key` 24 h) | M | F1B / F2 / F4.0 |
| `RF-26` | Audit/health viewer, monotonic chain verification, `DR_RECOVERY_EPOCH` (`dr-challenge`/`dr-ack`), CRL air-gap status | S | F2 |
| `RF-27` | Immediate device/user revocation (`RwLock`, exempt from RAM `503`, WSS drop `< 500 ms`, barge-in `< 250 ms`) | M | F1A / F1B / F1C-core |

## Non-Functional Requirements (RNF-01..RNF-18)

| ID | Summary | MoSCoW | Target Phase |
| :--- | :--- | :--- | :--- |
| `RNF-01` | Routing latency (N1 p95: `<= 150` / `<= 1200` / `<= 3500 ms` by HW) and L2 fast path (`<= 500 ms`) | M | F1A / F3 |
| `RNF-02` | Conversational voice latency (`whisper-small` CPU p95 `<= 2.8 s` / `<= 3.8 s` RAG / `<= 6.0 s` cold; Hub fallback `<= 5.5 s`) | M | F1C-core / F3 |
| `RNF-03` | Text chat TTFT p95 (incl. post-`<think>`) and encrypted RAG latency by HW | M | F1A / F1B / F3 |
| `RNF-04` | Strict VRAM (`<= 5.2 GB` target), 32 GB exclusive dev profiles, idle TTLs (`5/10/15 min`), CPU RAM arbiter (`503`), offline queue `<= 2 GB / 24 h`, B2B multi-slot | M | F1A / F1B / F1C-core / F2 / F3 / F4.0 |
| `RNF-05` | Minimal footprint (`nuka-server <= 192 MiB RSS` idle, `0 ort`, `70.3 MiB` cache, `soft_heap_limit64(96 MiB)`), `mpsc` 2-queue writer, copy-to-temp `rekey`, single-tenant B2B | M | F0 / F1A / F1B / F1C-core / F3 / F4.0 |
| `RNF-06` | Graceful degradation, `nuka-gpu-gateway :8444` (`zero-vault-key-at-rest`, 4 endpoints incl. STT), failover `< 3 s` warm / `< 6 s` cold, offline mode | M | F1B / F3 |
| `RNF-07` | Encryption at rest (`rusqlite >= 0.44.0`, `SQLCipher >= 4.21.0 (4.21.0 bundled / 4.22.0 estable)`, `sqlite-vec 0.1.9`, `0 aws-lc-*`, `nuka-<domain>-v1\0`, 21+6 tables, `REENCRYPT_ALL`, `STREAM`, `NUKT`) | M (S: Qdrant F4.0) | F0 / F4.0 |
| `RNF-08` | Encryption in transit (WireGuard + TLS 1.3 + SPKI), `SafeHttpClient` 6 profiles, `:8443`/`:8445`/`:8446`/`:8081`, rate limits, no cookies/CORS | M | F0 / F1B / F3 |
| `RNF-09` | `PASETO v4.public`, `/auth/refresh` (TTL 30 d + PoP), QR PoP + SAS + `server_confirm_otp`, X.509 + TUF 2-of-3 CRL, WSS first-frame ticket, `ES256` DER low-S, JCS 0-float | M | F0 / F4.0 |
| `RNF-10` | 100% Linux LTS backend (`Ubuntu Server 26.04 LTS` / WSL2), `bwrap`+AppArmor+`seccomp`+cgroup v2, Dual MCP `ADR-010` | M | F1B / F2 / F4.0 |
| `RNF-11` | 6 anti-IPI barriers, STRIDE, OWASP `LLM`/`ASI`/`MCP`/`API` Top 10, `run_redteam_wsl_airgap.sh` (`nightly-fast` 40 / `pre-release` 80), Garak F1A+, PyRIT F1D, DAST, external pentest F4.0 | M | F1A / F1B / F1D / F2 / F3 / F4.0 |
| `RNF-12` | `restic` 3-2-1 (`14 d` personal / `30 d` B2B, `RPO <= 1 h` off-box), `systemd-pcrlock` + `fwupd`, BIP-39 Recovery Kit, `:8446 REMOTE_ES256`, DR drills, 5-yr migrations | M | F0 / F3 / F4.0 |
| `RNF-13` | Zero-PII observability (`RedactingJsonLayer`, `Redacted<T>`, `:8445 /metrics`, optional `otel`), tiered CVE policy (`Launch`/`Enterprise`), 5 runbooks | M | F0 / F2 / F3 / F4.0 |
| `RNF-14` | Portability and unified declarative profiles (`Ubuntu Server 26.04 LTS` / WSL2, Win11 24H2+ client) | M | F0 / F3 |
| `RNF-15` | Commercial license hygiene (`PolyForm NC 1.0.0`, `All Rights Reserved` branding, `global-min-publish-age = "7 days"`, `cargo-deny >= 0.22.3`, `verify_py_licenses.py`, `verify_models_lock.py`, `restic`) | M | F0 / F4.0 |
| `RNF-16` | Deterministic TDD (`trait Clock`, 24 fakes), `cargo metadata` DAG, `#![forbid(unsafe_code)]`, GH Actions `ubuntu:26.04` real SQLCipher, `85/75/80` cov, `cargo-fuzz` 4+2, `cargo-mutants` F1D, `Hypothesis` | M | F0 / F1A / F1B / F1D / F2 / F3 |
| `RNF-17` | Tiered availability (`Launch >= 99.0%` NBD / `Enterprise >= 99.5%` MSP), single-tenant HA/spare/UPS/RAID-1/SMART | M | F3 / F4.0 |
| `RNF-18` | B2B RBAC (4 roles: `OWNER`, `ADMIN`, `MEMBER`, `AUDITOR = DPO`), multi-`OWNER`, optional OIDC SSO (never replaces `ES256`), `reconcile`, single-tenant SME | M | F4.0 (B2B) |

## Legal Requirements (RLEG-01..RLEG-13)

| ID | Summary | MoSCoW | Target Phase |
| :--- | :--- | :--- | :--- |
| `RLEG-01` | Domain separation, anti-taint SQL `CHECK`s, minors Art. 8 RGPD / Art. 7 LOPDGDD `>= 14` (B2C F4.x) | M (W: minors B2C F4.x) | F0 / F1A / F4.x |
| `RLEG-02` | Hard exfiltration block on `TERCEROS`/`CONFIDENTIAL` and `tier:cloud_byo` default OFF EU ZDR guard | M | F1A / F1B / F2 |
| `RLEG-03` | Bilingual ES/EN `Apache-2.0` pseudonymization (`GLiNER2` ONNX, `>= 250` texts, `F1 >= 92%`) | M | F2 |
| `RLEG-04` | Limited retention defaults, rotating `restic` backups (`14 d`/`30 d`) + tombstone replay, no indefinite WORM | M | F0 / F1B |
| `RLEG-05` | Immutable chained audit (`audit_epoch_seals PK(tenant_id, epoch_id)` sentinel `0`, `dr-ack <= restored + 16`), RAT Art. 30, DPO Art. 37 | M | F0 / F2 / F4.0 |
| `RLEG-06` | Full ARSOLP rights (Arts. 12.3, 15-22 RGPD) via TLS body, RBAC separation B2B | M | F2 / F4.0 |
| `RLEG-07` | Optional diarization default OFF (`tenants.diarization_enabled = 0`) pending DPIA Art. 9; permanent non-biometric fallback | M | F2 |
| `RLEG-08` | Explicit opt-in meeting consent (`consent_mode`, no `CASCADE`), withdraw endpoint, physical mute/LED/guest mode | M | F2 / F3 |
| `RLEG-09` | EU AI Act + Digital Omnibus (`Reg. 2026/1744`), Provider vs Deployer + Art. 25, Art. 5(1)(ba)-(bb), Art. 50(1)/(2)/(5), C2PA CA/TSA + `AudioSeal`, Annex III `4.a`/`4.b` guards | M | F1C-core / F2 / F4.0 |
| `RLEG-10` | CRA (`Reg. 2024/2847` + `2025/2392` + Class I contingency), 10-yr tech file, TUF `2-of-3`, SBOM per SKU, `SECURITY.md`, PLD (`2024/2853`) | M (W: B2C F4.x) | F0 / F4.0 / F4.x |
| `RLEG-11` | DPIA/EIPD (Art. 9 & Art. 6.1.f), RAT, DPO review, ePrivacy/LSSI-CE, 100% BYO-OAuth | M | F2 |
| `RLEG-12` | Workplace digital rights, algorithmic transparency (`ET 64.4.d`), LOPDGDD Arts. 87-89, DPA Art. 28, Arts. 33.5/34 | M | F4.0 (B2B) |
| `RLEG-13` | Store policies (Google Play / Microsoft Store, `Win32 Authenticode` Flutter Win11 only), 16 KB ELF `Silero VAD`, WCAG 2.2 AA/AAA / EN 301 549 / EAA (`Dir. 2019/882`) | M (S: WCAG F4.0; W: EAA B2C F4.x) | F1C-core / F4.0 / F4.x |

## Hardware, OS, Language & Push Requirements (RHW-01..RHW-04)

| ID | Summary | MoSCoW | Target Phase |
| :--- | :--- | :--- | :--- |
| `RHW-01` | Real dev hardware (0 EUR/mo) with 32 GB exclusive profiles, Android 12+ dev (11+ min), F3 HA + ESP32-S3 Wyoming | M | F0 / F1A / F3 |
| `RHW-02` | OS matrix: backend 100% `Ubuntu Server 26.04 LTS` / WSL2; Win11 `24H2+` desktop Flutter client (+ optional Vulkan `8845HS`) | M | F0 / F3 / F4.0 |
| `RHW-03` | Symmetric ES/EN bilingual support, 0% GPL/NC/SA/CC-BY, extensible `LanguagePack` (ISO 639-1) | M | F1A / F1B / F1C-core / F1D / F2 / F4.0 |
| `RHW-04` | Private push (`UnifiedPush/ntfy`, opaque `wake_id`, 0 EUR/mo WSL2 + Tailscale Free/LAN F1B-F2, Hub 24/7 F3) | M | F1B / F3 |
