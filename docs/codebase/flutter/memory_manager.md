# Module: `flutter/memory_manager` (`client_flutter/lib/features/memory_manager`)

- **Status:** `G4-PASS` (`F1A Step 2B`, `64/64` Flutter tests PASS, `89.90%` overall line coverage, `0` analyzer issues)
- **Owner Skill:** `nuka-flutter-client`
- **Phase:** `F1A` Step 2B
- **Requirements:** `RF-11, RF-12`
- **ADRs:** `ADR-001`

## Responsibility
"What Nuka knows about me" UI card for listing, verifying, editing, and deleting Layer-2 personal memories (`<= 500 ms` with `PRAGMA secure_delete = ON`) and managing user context rules via `nuka-server` API v1 endpoints.

## Key Interfaces & Entry Points
- `client_flutter/lib/features/memory_manager/memory_manager_card.dart`: `MemoryManagerCard` (distinguishes quarantined vs verified Layer-2 memories, plus user context rules UI)
- `client_flutter/lib/features/memory_manager/memory_controller.dart`: Riverpod controller calling `GET/PATCH/DELETE /api/v1/memories` and `GET/PUT/DELETE /api/v1/rules`

## Dependencies & Forbidden Imports
- Allowed: `client_flutter/lib/core/` (`nuka_api_client.dart`, `api_v1_models.dart`, `nuka_tokens.dart`), `flutter_riverpod`
- Forbidden: `flutter_rust_bridge`, plaintext disk cache

## Invariants Enforced
- Clear visual distinction for Layer-2 quarantined (`user_verified = 0`) vs verified memories
- Zero plaintext persistence on client disk
- Symmetric ES/EN localization via `.arb`; respects `FLAG_SECURE`

## Tests & Gates
- `flutter test client_flutter/test/f1a_step2b_chat_and_memory_ui_test.dart` (`PASS`, included in `64/64` suite)
