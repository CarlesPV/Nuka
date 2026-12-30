# Module: `flutter/core` (`client_flutter/lib/core`)

- **Status:** `G4-PASS` (Flutter `3.50.4` / Dart `3.14.4` / `flutter_riverpod 3.5.0`, `material_ui`/`cupertino_ui`, WCAG 2.2 AA/AAA Palette A "Hielo" + `controlBorder >= 3:1` + high-contrast themes, adaptive M3 `NukaShell`, `FLAG_SECURE` on initial mount & tab switches, `NukaSha256`, `SpkiPinVerifier`, `JcsCanonicalizer`, `l3_crypto.dart`, `PairingCrypto`, `HttpNukaApiClient`/`InMemoryNukaApiRepository`, `SafeMarkdownView`, `api_v1_models.dart` incl. 7 L3/push DTOs; `113/113` Flutter tests PASS, `86.41%` overall / `88.51%` `lib/core/` line coverage, `0` analyzer issues, `0` new deps in `pubspec.yaml`)
- **Owner Skill:** `nuka-flutter-client`
- **Phase:** `F1B` Step 2A (`l3_crypto.dart`, 7 L3/push DTOs, L3 endpoints; plus `F1A` Auth/Devices/Pairing and Step 2B)
- **Requirements:** `RF-23, RF-24, RF-27, RNF-08, RNF-09, RNF-16, RLEG-13, RHW-03`
- **ADRs:** `ADR-001`

## Responsibility
Shared Flutter foundation: Design System v3.0 tokens (`Palette A "Hielo"`), Material theme, `FLAG_SECURE` platform channel (applied on initial mount and tab switches), deterministic SHA-256 and TLS SPKI pinning, hardened REST/WSS API client, fail-closed safe Markdown AST renderer, mascot state machine enum, and symmetric ES/EN localization (`l10n`).

## Key Interfaces & Entry Points
- `client_flutter/lib/app.dart`, `client_flutter/lib/main.dart`: app bootstrap and adaptive M3 `NukaShell` (`FLAG_SECURE` on initial mount & tab switches)
- `client_flutter/lib/core/theme/nuka_tokens.dart`: token definitions
- `client_flutter/lib/core/theme/nuka_theme.dart`: light/dark & high-contrast theme wiring
- `client_flutter/lib/core/security/flag_secure_channel.dart`: Android `FLAG_SECURE` channel
- `client_flutter/lib/core/security/session_config.dart`: session/endpoint configuration
- `client_flutter/lib/core/security/sha256.dart`: `NukaSha256` pure-Dart digest helper
- `client_flutter/lib/core/security/spki_pinning.dart`: `SpkiPinVerifier` using `SecurityContext(withTrustedRoots: false)`
- `client_flutter/lib/core/security/jcs_canonicalizer.dart`: `JcsCanonicalizer` (RFC 8785 deterministic canonical JSON, zero floats)
- `client_flutter/lib/core/security/l3_crypto.dart`: recursive-descent 0-float + duplicate-key JSON parser, byte-for-byte Rust JCS parity, `WakeDeduplicator`
- `client_flutter/lib/core/security/pairing_crypto.dart`: `PairingCrypto`, `NukaHardwareSigner`, `NukaPendingKeyRotation`, `SoftwareTestP256Signer` (ES256 PoP, SAS/OTP verification, dual-signed key rotation)
- `client_flutter/lib/core/api/api_v1_models.dart`: strict immutable Dart DTOs incl. 7 L3/push DTOs (`v == 1`, status/epoch bounds, unknown-key rejection, zero new `pubspec.yaml` deps) matching `contracts/openapi.v1.json`
- `client_flutter/lib/core/api/nuka_api_client.dart`: `HttpNukaApiClient` (1 MiB response cap, redirects disabled, zero raw error reflection, WS first-frame JSON auth, 64 KiB frame cap, monotonic `seq`, L3 endpoints)
- `client_flutter/lib/core/api/nuka_api_repository.dart`: repository abstraction & `InMemoryNukaApiRepository` incl. L3 endpoints
- `client_flutter/lib/core/markdown/safe_markdown.dart`: `SafeMarkdownView` (`O(N)` parser, nested/fullwidth/unclosed `<think>` fail-closed stripping, URI allowlist)
- `client_flutter/lib/core/mascot/nuka_mascot_state.dart`: mascot state enum
- `client_flutter/lib/l10n/app_es.arb`, `client_flutter/lib/l10n/app_en.arb`: `137` symmetric ES/EN `.arb` keys

## Dependencies & Forbidden Imports
- Allowed: `flutter`, `flutter_localizations`, `material_ui`, `cupertino_ui`, `flutter_riverpod` (`^3.5.0`), `intl`
- Forbidden: `flutter_rust_bridge`, `google_fonts`, `firebase_messaging`/`fcm_blind`

## Invariants Enforced
- Zero runtime font fetching (local OFL fonts bundled in F1A); zero new `pubspec.yaml` dependencies
- Zero Firebase Cloud Messaging (uses `UnifiedPush/ntfy`)
- `SpkiPinVerifier` initializes `SecurityContext(withTrustedRoots: false)` for pinned TLS verification
- `HttpNukaApiClient` enforces 1 MiB body cap, disables HTTP redirects, never reflects raw server errors, authenticates WS via first-frame JSON only, caps WS frames at 64 KiB, and enforces monotonic `seq`
- `SafeMarkdownView` uses an `O(N)` parser, strips nested/fullwidth/unclosed `<think>` tags fail-closed, and restricts links to an explicit URI allowlist
- `FLAG_SECURE` enforced on initial mount and tab switches
- Zero forbidden Unicode/emojis in `.arb` files; zero `TextScaler.noScaling`
- EAA / EN 301 549 / WCAG 2.2 AA/AAA (`ColorScheme.outline` >= 3:1, `>= 48x48 dp`, 200% reflow, TalkBack/NVDA semantics, adaptive `Compact`/`Medium`/`Large` shell)

## Tests & Gates
- `flutter analyze` (`0` issues) + `flutter test` (`113/113` PASS, `86.41%` overall / `88.51%` `lib/core/` line coverage) under `client_flutter/test/`:
  - `api_v1_contract_test.dart`, `tokens_parity_test.dart`, `app_smoke_test.dart`, `a11y_and_adaptive_test.dart`, `mascot_state_machine_test.dart`
  - `f1a_step2b_api_and_ws_test.dart`, `f1a_step2b_security_and_markdown_test.dart`, `f1a_auth_devices_pairing_test.dart`
- Coverage target: `>= 80%` (`lib/core/` achieved `88.51%`)
