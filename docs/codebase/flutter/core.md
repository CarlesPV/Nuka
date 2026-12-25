# Module: `flutter/core` (`client_flutter/lib/core`)

- **Status:** `IMPL` (tokens, theme, `FLAG_SECURE`, mascot state enum, ES/EN `.arb`)
- **Owner Skill:** `nuka-flutter-client`
- **Phase:** `F0` (hardening F1A-F4.0)
- **Requirements:** `RF-23, RF-24, RLEG-13, RHW-03`
- **ADRs:** `ADR-001`

## Responsibility
Shared Flutter foundation: Design System v3.0 tokens (`Palette A "Hielo"`), Material theme, `FLAG_SECURE` platform channel, mascot state machine enum, and symmetric ES/EN localization (`l10n`).

## Key Interfaces & Entry Points
- `client_flutter/lib/app.dart`, `client_flutter/lib/main.dart`: app bootstrap
- `client_flutter/lib/core/theme/nuka_tokens.dart`: token definitions
- `client_flutter/lib/core/theme/nuka_theme.dart`: light/dark theme wiring
- `client_flutter/lib/core/security/flag_secure_channel.dart`: Android `FLAG_SECURE` channel
- `client_flutter/lib/core/mascot/nuka_mascot_state.dart`: mascot state enum
- `client_flutter/lib/l10n/app_es.arb`, `client_flutter/lib/l10n/app_en.arb`: ES/EN strings

## Dependencies & Forbidden Imports
- Allowed: `flutter`, `flutter_localizations`, `flutter_riverpod`, `intl`
- Forbidden: `flutter_rust_bridge`, `google_fonts`, `firebase_messaging`/`fcm_blind`

## Invariants Enforced
- Zero runtime font fetching (local OFL fonts bundled in F1A)
- Zero Firebase Cloud Messaging (uses `UnifiedPush/ntfy`)
- Zero forbidden Unicode/emojis in `.arb` files

## Tests & Gates
- `flutter analyze` + `flutter test` under `client_flutter/test/`
- Coverage target: `>= 80%` (core)
