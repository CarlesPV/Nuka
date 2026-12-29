# Module: `flutter/assistant_chat` (`client_flutter/lib/features/assistant_chat`)

- **Status:** `G4-PASS` (`F1A Step 2B`, `64/64` Flutter tests PASS, `89.90%` overall line coverage, `0` analyzer issues)
- **Owner Skill:** `nuka-flutter-client`
- **Phase:** `F1A` Step 2B (voice F1C-core)
- **Requirements:** `RF-05, RF-06, RF-10, RF-23, RNF-03, RLEG-09`
- **ADRs:** `ADR-001`

## Responsibility
Assistant chat screen and PTT voice controls bar. Connects to `nuka-server` REST/WSS via `HttpNukaApiClient`, renders assistant output strictly through `SafeMarkdownView`, displays EU AI Act Art. 50 disclosure and taint banner, supports fork-clean and turn cancel, and provides a 0-PII AI-abuse reporting dialog.

## Key Interfaces & Entry Points
- `client_flutter/lib/features/assistant_chat/assistant_chat_page.dart`: `AssistantChatPage` (Art. 50 disclosure, taint banner, fork-clean, cancel, `SafeMarkdownView`)
- `client_flutter/lib/features/assistant_chat/chat_controller.dart`: Riverpod controller coordinating REST history, WSS streaming (monotonic `seq`), cancel, and fork-clean
- `client_flutter/lib/features/assistant_chat/ai_abuse_report_dialog.dart`: 0-PII AI-abuse report dialog targeting `POST /api/v1/reports/ai-abuse`
- `client_flutter/lib/features/assistant_chat/voice_controls_bar.dart`: PTT voice bar scaffold (voice pipeline F1C-core)

## Dependencies & Forbidden Imports
- Allowed: `client_flutter/lib/core/` (`nuka_api_client.dart`, `safe_markdown.dart`, `api_v1_models.dart`, `nuka_tokens.dart`), `flutter_riverpod`
- Forbidden: `flutter_rust_bridge`, `google_fonts`, `firebase_messaging`

## Invariants Enforced
- Renders AST Markdown via `SafeMarkdownView` only (never raw HTML); nested/fullwidth/unclosed `<think>` stripped fail-closed
- Zero `<think>...</think>` display in chat UI
- Surfaces EU AI Act Art. 50 AI disclosure and active taint banner
- 0-PII AI-abuse reporting dialog with closed category allowlist
- Symmetric ES/EN localization via `.arb`; supports 200% `TextScaler` reflow

## Tests & Gates
- `flutter test client_flutter/test/f1a_step2b_chat_and_memory_ui_test.dart` (`PASS`, included in `64/64` suite)
