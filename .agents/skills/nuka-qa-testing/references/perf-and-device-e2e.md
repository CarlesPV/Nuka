# Performance Budgets and Physical Device E2E (Nuka v5.4.0)

Source of truth: `docs/02_Documento_de_Requisitos.md` (`RNF-01`..`RNF-06`, `RNF-17`), `docs/04_Ingenieria_Seguridad_y_QA.md` sections 1.2 and 3.

## 1. Memory & Resource Budgets

| Metric | Budget / Target | Notes |
|---|---|---|
| `nuka-server` idle RSS | **`<= 192 MiB`** | `0 bytes ort`, `0 aws-lc-*`; `bins/nuka-tts-worker` isolated. |
| SQLCipher dual page cache | **`70.3 MiB <= 72 MiB`** | `vault_writer -8000`, `vault_interactive_reader -8000`, `vault_rag_reader -40000`, `ephemeral -16000`. |
| `sqlite3_soft_heap_limit64` | **`96 MiB`** | Prevents evicting active `70.3 MiB` cache; `PRAGMA shrink_memory` after `10 min` idle. |
| `Meta AudioSeal` overhead (F4.0) | `<= 120 MiB` RAM, `<= 80 ms` per `< 1 s` segment | Inside `bins/nuka-tts-worker`. |
| Worker idle TTLs | TTS `5 min`, `GLiNER2` `10 min`, embedder/reranker `15 min` | RAM arbiter returns `HTTP 503` + `Retry-After: 30` if free RAM `< 1.5 GB` (exempts `/healthz`, `/readyz`, `/devices/*/revoke`, `/l3/actions/*/resolve`, `/l3/actions/*/reconcile`). |
| `prod-hub-linux` RAM | `~7.5-13.7 GB` steady; `~9.7-15.9 GB` failover peak | Includes lazy `Qwen3.5-2B` fallback (`~2.2 GB`). Offline queue quota `<= 2 GB / 24 h`. |
| `dev-laptop-8845hs` RAM | `< 26 GB` with IDE open | Max 1 heavy worker at a time; no MoE 26B or 3-port red-team. |

## 2. Latency Budgets (`p95`)

| Flow | `dev-win-rtx3060ti` (CUDA) | `dev-laptop-8845hs` (Vulkan) | `prod-hub-linux` (CPU Ryzen `>= 6C/12T`) |
|---|---|---|---|
| Router **N0** (deterministic) | `< 50 ms` | `< 50 ms` | `< 50 ms` |
| Router **N1** (`[qwen3.5-4b]` / CPU) | **`<= 150 ms`** | **`<= 1200 ms`** | **`<= 3500 ms`** |
| Chat TTFT (`enable_thinking: false`) | `<= 1.5 s` | `<= 2.5 s` | `<= 3.5 s` short / `<= 5.0 s` (`<= 2000` tok) |
| Chat TTFT (reasoning, post-`<think>`) | `<= 4.0 s` | - | - |
| Voice **PTT warm** (no RAG, ES/EN) | **`<= 2.8 s`** | `<= 4.0 s` | `<= 5.5 s` (fallback `whisper-small`) |
| Voice **PTT warm** (with RAG) | `<= 3.8 s` | `<= 5.4 s` | - |
| Voice **PTT cold** (after idle TTL) | **`<= 6.0 s`** | `<= 8.0 s` | - |
| Voice **HEAVY warm** | `<= 8.5 s` | - | - |
| RAG hybrid (no rerank, 50k chunks) | `<= 80 ms` | `<= 80 ms` | `<= 80 ms` |
| RAG + **`bge-reranker-v2-m3`** INT8 | **`<= 450 ms`** | **`<= 450 ms`** | **`<= 600 ms`** (AVX-512) / **`<= 1100 ms`** (no AVX-512) |
| Home Assistant L2 local (F3) | - | - | `<= 500 ms` (STT end -> HA `:8123`) |
| Worker GPU failover (`prod-hybrid`) | **`< 3 s` warm / `< 6 s` cold** | - | - |
| Barge-in cancellation / kill-switch | `< 250 ms` barge-in / `< 100 ms` kill-switch | - | - |
| Device revocation (`RwLock` + WSS) | `< 500 ms` | `< 500 ms` | `< 500 ms` |

*Accuracy companion gates (Gate 4):* Router `>= 95%` accuracy (`>= 98%` JSON Schema validity), RAG `Recall@5 >= 0.88`, `DeepEval Faithfulness >= 0.90`, `ContextualPrecision >= 0.85`, PII F1 `>= 92%` (F2), G2P ES `PER <= 2%` (F1D), STT PTT `WER <= 12%`, Meetings F2 `WER <= 10%` / `DER <= 15%`, OCR `CER <= 5%`, `microWakeWord` `<= 0.5 FA/24 h` & `>= 95% TPR`.

## 3. Physical Device E2E (`just ci-device-e2e` - Plano 4)

Run on demand and before closing any milestone/phase.

### Android Device (Dev: **Android 12+**, Product Minimum: **Android 11+**)
- [ ] QR PoP pairing + `confirm-sas` (6-digit SAS) + 8-digit `server_confirm_otp` (TTL `120 s`, 1 attempt).
- [ ] Offline X.509 attestation + CRL bundle (`crl_signer_ed25519` -> `VERIFIED_OFFLINE_CRL`).
- [ ] Hardware `ES256` ASN.1 DER low-S signing for L3 approval, `REJECT`, `INQUIRY`, and `reconcile`.
- [ ] `UnifiedPush / ntfy` self-hosted delivery with opaque `wake_id` (zero `ntfy.sh`).
- [ ] `Silero VAD` PTT capture + barge-in (`< 250 ms`) + `"Hola, Shiny"` trigger (text & PTT).
- [ ] Revocation kills WSS session in `< 500 ms` and purges encrypted offline cache.
- [ ] `FLAG_SECURE` enabled on sensitive screens, `allowBackup="false"`, biometric/PIN lock, OWASP MASVS checklist green.
- [ ] `readelf -l` confirms `LOAD Align = 0x4000` (16 KB ELF) across all packaged `.so` files (NDK r28+).
- [ ] EAA / EN 301 549 / WCAG 2.2 checks pass: TalkBack `Semantics` traversal, `>= 48x48 dp` targets, `200%` `textScaler` zero overflow, `meetsGuideline` (`androidTapTargetGuideline`, `labeledTapTargetGuideline`, `textContrastGuideline`).

### Windows Desktop Client (**Windows 11 `24H2+`** Native Flutter Only)
- [ ] Connects to Linux LTS `nuka-server` over WireGuard / TLS 1.3 with SPKI pinning.
- [ ] Hardware CNG / TPM 2.0 `ES256` key generation and DER low-S conversion verified against Rust golden vectors.
- [ ] `NukaMascotPainter` renders at 60/120 Hz across all 9 states + 2 overlays (`reducedMotion` static poses verified; WCAG 2.2 AA/AAA contrast across all surfaces incl. `surface2` & `controlBorder`).
- [ ] NVDA / Narrator keyboard & screen-reader pass: `Ctrl+1..4`, `Escape`, logical tab order, visible `>= 2px` / `>= 3:1` focus ring, adaptive `NavigationBar`/`NavigationRail`/`NavigationDrawer`, `200%` `textScaler` reflow.
- [ ] `Win32 Authenticode` signing verified for F4.0 release installers (MSIX optional).
