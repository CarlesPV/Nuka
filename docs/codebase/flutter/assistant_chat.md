# Module: `flutter/assistant_chat` (`client_flutter/lib/features/assistant_chat`)

- **Status:** `PRE-CODE` (UI scaffold)
- **Owner Skill:** `nuka-flutter-client`
- **Phase:** `F1A` (voice F1C-core)
- **Requirements:** `RF-05, RF-06, RF-23, RNF-03`
- **ADRs:** `ADR-001`

## Responsibility
Assistant chat screen and PTT voice controls bar. Renders AST Markdown only (never raw HTML), enforces zero `<think>` leakage, and connects to `nuka-server` REST/WSS in F1A.

## Key Interfaces & Entry Points
- `client_flutter/lib/features/assistant_chat/assistant_chat_page.dart`: chat view scaffold
- `client_flutter/lib/features/assistant_chat/voice_controls_bar.dart`: PTT voice bar scaffold

## Dependencies & Forbidden Imports
- Allowed: `client_flutter/lib/core/`, `flutter_riverpod`
- Forbidden: `flutter_rust_bridge`, `google_fonts`, `firebase_messaging`

## Invariants Enforced
- Symmetric ES/EN localization via `.arb`
- Zero `<think>...</think>` display in chat UI

## Tests & Gates
- Widget tests: pending F1A
