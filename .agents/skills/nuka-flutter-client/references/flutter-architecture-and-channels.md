# Flutter Architecture and Channels (Nuka v5.4.0)

Source of truth: `docs/03_Documento_de_Arquitectura.md` sections 2.1, 4.1, 6.1, 6.2 and `design/DESIGN_SYSTEM.md` section 3.

## 1. Module Structure (`client_flutter/lib/features/`)

State management uses **Riverpod 3.x (`flutter_riverpod ^3.5.0`, `Notifier`/`AsyncNotifier`, unified `Ref`)** on **Flutter `3.50.4` / Dart `3.14.4`**. Four user-facing tabs map to 6 feature modules (responsive shell and a11y contracts in [adaptive-responsive-layouts.md](./adaptive-responsive-layouts.md) and [accessibility-eaa-wcag22.md](./accessibility-eaa-wcag22.md)):

| Tab | Feature Module(s) | Core Responsibilities |
|---|---|---|
| `Inicio` | `nuka_mascot/` | Free-standing `NukaMascotPainter` (`showBackground: false`), `reducedMotion`, `backgroundThrottle`, `petting` blocked in 7 states (incl. `thinking`), `waiting_approval (5)` aggregating `PENDING_REVIEW` and `WAITING_DATA` (`INQUIRY`). |
| `Chat` | `assistant_chat/` | Art. 50 AI notice, `Reportar` button (`POST /api/v1/reports/ai-abuse`), `Empezar chat limpio` (`POST .../fork-clean`), `TERCEROS` / `TAINT_SPILLOVER` separator, meeting explicit opt-in consent modal (`consent_mode`, `diarization_enabled = 0` default), hardened Markdown AST (blocks `<img>`, remote refs, `data:`, `javascript:`, `file://`, `mailto:body= >= 256 B`), 0 `<think>` tokens. |
| `Pendientes` | `approvals_inbox/` | L3 queue (`FLAG_SECURE`), always-visible `TAINTED` alert, Punycode (`xn--`), RFC 7396 diff editor, `llm.escalate_cloud_byo` redacted viewer (F2 *Should*), `UNKNOWN_EXTERNAL_OUTCOME` manual reconcile card, hardware `ES256` signing. |
| `Ajustes` | `modular_packs/`, `memory_manager/`, `system_audit/` | Active packs & `LanguagePack` status, *Qué recuerda Nuka* (`GET/PATCH/DELETE /api/v1/memories`), QR PoP + SAS + OTP pairing, *Estado de tu servidor (`RF-26`)* (`audit_epoch_seals`, `dr-challenge`/`dr-ack`, `UNVERIFIED_OFFLINE`, CRL age `crl_max_age_days > 30` badge, `play_store` Doze notice). |

## 2. REST OpenAPI 3.1 & WSS Ticket Auth

- **Single source of truth:** DTOs generated from backend OpenAPI 3.1 (`utoipa 6.0.0`/`schemars 1.2`, exported via `nuka-server admin export openapi` to `contracts/openapi.v1.json`), verified against Dart in Gate 3. All JSON payloads use integer `"v": 1`.
- **REST conventions:** RFC 9457 Problem Details (`application/problem+json`, `X-Trace-Id`, 0 PII), `Idempotency-Key` on mutators, cursor pagination (`default=50, max=100`), zero cookies, zero CORS.
- **TLS 1.3 + SPKI Pinning:** Pin both `spki_sha256_primary` and `spki_sha256_backup` (private CA with SAN `IP:`). Reject any TLS handshake whose presented SPKI mismatches before sending tokens.
- **Access & Refresh Auth:** `PASETO v4.public` (`exp <= 15 min`). `POST /api/v1/auth/refresh` sends opaque refresh token (`30 d` family TTL) + `ES256` PoP signature (`"nuka-refresh-pop-v1\0"`).
- **WSS `30 s / 3 s` Ticket Auth (`WSS /api/v1/ws`):**
  1. Call `POST /api/v1/ws/ticket` -> returns single-use ephemeral ticket (`TTL 30 s`, bound to `(tenant_id, user_id, device_id, session_id)`).
  2. Open TLS 1.3 WSS connection.
  3. Send the ticket **exclusively in the first authenticated JSON frame within `3 s`** (query string and `Sec-WebSocket-Protocol` are strictly forbidden).
  4. Maintain monotonic `seq` / `Last-Event-ID`, `ping`/`pong` keepalive, PTT binary frame cap `<= 64 KiB`, backpressure (`1009`/`1013`), and `< 250 ms` barge-in (`POST .../cancel`).

## 3. Native FFI Boundary (NO `flutter_rust_bridge`)

- **Allowed FFI:** Local **`Silero VAD` (`MIT`)** ONNX FFI only (compiled with NDK r28+, 16 KB ELF alignment) for client-side silence gating before WSS streaming.
- **Forbidden:** Do **NOT** introduce `flutter_rust_bridge` or embed server Rust crates inside `client_flutter/`. All backend logic lives on `nuka-server` over REST/WSS.

## 4. Localization, Fonts, Offline Cache & Future Platforms

- **Symmetric `.arb` ES/EN:** Driven by `LanguagePack` ISO 639-1 and `GET /api/v1/capabilities` (`supported_languages`). Non-enabled languages show a clear *best-effort* notice (no native TTS, `cloud_byo` fail-closed).
- **Local OFL fonts:** Bundle `Plus Jakarta Sans` and `JetBrains Mono` in `client_flutter/assets/fonts/`. Zero runtime Google Fonts fetches.
- **Encrypted offline cache:** Read-only MVP snapshot encrypted with AES-GCM via `AndroidKeyStore`/DPAPI key; refresh immediately on WSS reconnect; **full wipe on revocation** plus biometric/PIN app lock.
- **Future Apple readiness (F0-F4.0 gated off):** No iOS/macOS builds in F0-F4.0, but keep DDL/DTO enums ready (`APPLE_APP_ATTEST`, `SECURE_ENCLAVE`).
