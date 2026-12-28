# Module: `flutter/core` (`client_flutter/lib/core`)

- **Status:** `IMPL` (Flutter `3.50.4` / Dart `3.14.4` / `flutter_riverpod 3.5.0`, `material_ui`/`cupertino_ui`, WCAG 2.2 AA/AAA Palette A "Hielo" + `controlBorder >= 3:1` + high-contrast themes, adaptive M3 `NukaShell`, `FLAG_SECURE`, OS locale + reduced motion, `api_v1_models.dart`, 23 Flutter tests PASS)
- **Owner Skill:** `nuka-flutter-client`
- **Phase:** `F0` (hardening F1A-F4.0)
- **Requirements:** `RF-23, RF-24, RNF-09, RNF-16, RLEG-13, RHW-03`
- **ADRs:** `ADR-001`

## Responsibility
Shared Flutter foundation: Design System v3.0 tokens (`Palette A "Hielo"`), Material theme, `FLAG_SECURE` platform channel, mascot state machine enum, and symmetric ES/EN localization (`l10n`).

## Key Interfaces & Entry Points
- `client_flutter/lib/app.dart`, `client_flutter/lib/main.dart`: app bootstrap
- `client_flutter/lib/core/theme/nuka_tokens.dart`: token definitions
- `client_flutter/lib/core/theme/nuka_theme.dart`: light/dark theme wiring
- `client_flutter/lib/core/security/flag_secure_channel.dart`: Android `FLAG_SECURE` channel
- `client_flutter/lib/core/mascot/nuka_mascot_state.dart`: mascot state enum
- `client_flutter/lib/core/api/api_v1_models.dart`: 10 strict immutable Dart DTOs (`v == 1`, status/epoch bounds, unknown-key rejection, zero new `pubspec.yaml` deps) matching `contracts/openapi.v1.json`
- `client_flutter/lib/l10n/app_es.arb`, `client_flutter/lib/l10n/app_en.arb`: ES/EN strings

## Dependencies & Forbidden Imports
- Allowed: `flutter`, `flutter_localizations`, `material_ui`, `cupertino_ui`, `flutter_riverpod` (`^3.5.0`), `intl`
- Forbidden: `flutter_rust_bridge`, `google_fonts`, `firebase_messaging`/`fcm_blind`

## Invariants Enforced
- Zero runtime font fetching (local OFL fonts bundled in F1A)
- Zero Firebase Cloud Messaging (uses `UnifiedPush/ntfy`)
- Zero forbidden Unicode/emojis in `.arb` files; zero `TextScaler.noScaling`
- EAA / EN 301 549 / WCAG 2.2 AA/AAA (`ColorScheme.outline` >= 3:1, `>= 48x48 dp`, 200% reflow, TalkBack/NVDA semantics, adaptive `Compact`/`Medium`/`Large` shell)

## Tests & Gates
- `flutter analyze` (0 issues) + `flutter test` (`23/23` PASS) under `client_flutter/test/`, including `api_v1_contract_test.dart`, `tokens_parity_test.dart`, `app_smoke_test.dart`, and `a11y_and_adaptive_test.dart` (`meetsGuideline`, 200% `TextScaler`, breakpoints)
- Coverage target: `>= 80%` (core)
