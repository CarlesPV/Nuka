---
name: nuka-flutter-client
description: Develops and hardens the native Nuka Flutter client (`client_flutter/`) for Android 11+/12+ and Windows 11 `24H2+`. Use when working on Riverpod modules, OpenAPI 3.1 REST/WSS ticket auth, SPKI pinning, `Silero VAD` FFI, `AndroidKeyStore`/CNG-TPM `ES256`, `direct_mdm` vs `play_store` flavors, 16 KB ELF alignment, L3 signing, or QR PoP/SAS pairing.
---

# Nuka Flutter Client Skill

Domain owner for `client_flutter/` (Dart/Riverpod), platform security channels, native audio VAD FFI, and cryptographic human-approval flows under Nuka v5.4.0.

## Scope & Boundaries

**Owns:**
- `client_flutter/` architecture (`Flutter 3.50.4` / `Dart 3.14.4` / `flutter_riverpod ^3.5.0`, 6 feature modules mapped to 4 tabs, `.arb` symmetric ES/EN l10n, local OFL fonts, Material 3 adaptive layouts, EAA/`WCAG 2.2 AA/AAA` accessibility).
- Transport security: OpenAPI 3.1 REST, WSS 30 s/3 s ticket auth, TLS 1.3 SPKI primary/backup pinning, `UnifiedPush`/`ntfy` opaque `wake_id` handling.
- Platform hardening: `AndroidKeyStore` TEE/StrongBox, Windows 11 `24H2+` CNG/TPM 2.0 `ES256` DER *low-S* normalization, `FLAG_SECURE`, `android:allowBackup="false"`, `direct_mdm` vs `play_store` flavors, NDK r28+ 16 KB ELF alignment, local `Silero VAD` FFI (no `flutter_rust_bridge`), F4.0 `Win32 Authenticode`.
- Client-side pairing (`QR PoP` + SAS 6-digit + `server_confirm_otp` 8-digit), L3 verification (`original_canonical_args_sha256`, RFC 7396 diff, Punycode, `INQUIRY`, `UNKNOWN_EXTERNAL_OUTCOME`), `dr-challenge`/`dr-ack`, and `audit_epoch_seals`.

**Does NOT own (delegate to peer skills):**
- Backend Rust server, SQLCipher, or broker execution (`nuka-rust-core`, `nuka-crypto-storage`).
- Visual palette, WCAG contrast ratios, mascot animation spec, or everyday copy (`nuka-ux-design-system`).
- Server-side STT/TTS/LLM models and Python workers (`nuka-ai-python-voice`).
- Independent STRIDE/OWASP/pentest sign-off (`nuka-cybersecurity`).

## Mandatory Workflow & Gate Responsibilities

1. **Gate 0 Contract:** Confirm OpenAPI 3.1 DTO parity, flavor matrix (`direct_mdm` vs `play_store`), and cryptographic domain tags (`nuka-*-v1\0`) before coding.
2. **Gate 1 TDD Red:** Write widget/unit tests covering ticket auth timeout, SPKI pin mismatch, `original_canonical_args_sha256` mismatch, JCS float rejection, and `der_low_s` normalization.
3. **Gate 2 Implementation:** Never add `flutter_rust_bridge`, runtime font fetches, cookies, `fcm_blind`, or plaintext offline caches. Preserve `FLAG_SECURE` on `Pendientes` and sensitive `Ajustes` subviews.
4. **Gate 3 & 4 Handoff:** Run the flavor/manifest/ELF script below and hand off to `nuka-cybersecurity` and `nuka-qa-testing`.

## Progressive Disclosure References

- [Flutter Architecture and Channels](./references/flutter-architecture-and-channels.md): `Flutter 3.50.4` / `Dart 3.14.4` / `flutter_riverpod ^3.5.0`, 6 modules -> 4 tabs, `utoipa 6.0.0`, REST/WSS 30s/3s ticket auth, SPKI pin, `Silero VAD` FFI only, `.arb` ES/EN, OFL fonts, future iOS/macOS enums.
- [Accessibility: EAA, EN 301 549, and WCAG 2.2](./references/accessibility-eaa-wcag22.md): TalkBack/NVDA `Semantics`, accessible `CustomPainter` mascot, Win11 keyboard nav (`Ctrl+1..4`, `Escape`, `>= 2px`/`>= 3:1` focus), `200%` text scaling (`TextScaler.noScaling` banned), `>= 48x48 dp`, automated `meetsGuideline` tests.
- [Adaptive and Responsive Layouts](./references/adaptive-responsive-layouts.md): Material 3 Window Size Classes (`Compact`..`Extra-large`), `NavigationBar` -> `NavigationRail` -> `NavigationDrawer`, two-pane views, `ConstrainedBox` reading width, foldables, Win11 `24H2+` desktop ergonomics.
- [Android and Windows Security](./references/android-windows-security.md): Android 11+/12+, `AndroidKeyStore`/CNG-TPM `ES256` DER *low-S*, `FLAG_SECURE`, `allowBackup="false"`, `direct_mdm` vs `play_store`, 16 KB ELF `readelf -l`, `UnifiedPush`/`ntfy`, Authenticode F4.0.
- [L3 and Pairing Flows](./references/l3-and-pairing-flows.md): Local SHA-256 JCS check, RFC 7396 diff, Punycode/confusables, `INQUIRY`, `UNKNOWN_EXTERNAL_OUTCOME` (`nuka-l3-reconcile-v1\0`), QR PoP + SAS + OTP, `dr-challenge`/`dr-ack`, `audit_epoch_seals`.
- [check_flutter_elf16k_and_flavors.py](./scripts/check_flutter_elf16k_and_flavors.py): Comment-stripped checks for banned deps (`flutter_rust_bridge`, `google_fonts`, `firebase_messaging`/`fcm_blind`), `allowBackup="false"`, `usesCleartextTraffic="false"`, `fullBackupContent="false"`, `FLAG_SECURE`, `.arb` ES/EN parity & hygiene, `TextScaler.noScaling` ban, OFL fonts, and 16 KB ELF alignment.

## Verification Checklist

- [ ] Run `python .agents/skills/nuka-flutter-client/scripts/check_flutter_elf16k_and_flavors.py --repo-root .` with exit code `0`.
- [ ] Confirm zero `flutter_rust_bridge`, zero `firebase_messaging`/`fcm_blind`, and zero runtime Google Fonts fetching in `pubspec.yaml`.
- [ ] Confirm zero `TextScaler.noScaling` in `client_flutter/lib/`, symmetric ES/EN `.arb` keys with zero forbidden Unicode, and TalkBack/NVDA `meetsGuideline` widget tests.
- [ ] Confirm `direct_mdm` vs `play_store` manifests enforce `android:allowBackup="false"` and exclude `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` from `play_store`.
- [ ] Confirm WSS ticket sent exclusively in first JSON frame (`<= 3 s`), never in query string or `Sec-WebSocket-Protocol`.
- [ ] Confirm all `ES256` signatures normalize to ASN.1 DER *low-S* and JCS rejects `float`.
- [ ] Confirm all Android `.so` binaries align `LOAD` segments to `0x4000` (16 KB) under NDK r28+.
