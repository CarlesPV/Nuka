# Module: `flutter/memory_manager` (`client_flutter/lib/features/memory_manager`)

- **Status:** `PRE-CODE` (UI scaffold)
- **Owner Skill:** `nuka-flutter-client`
- **Phase:** `F1A`
- **Requirements:** `RF-11, RF-12`
- **ADRs:** `ADR-001`

## Responsibility
"What Nuka knows about me" UI card for listing, verifying, editing, and deleting Layer-2 personal memories (`<= 500 ms` with `PRAGMA secure_delete = ON`).

## Key Interfaces & Entry Points
- `client_flutter/lib/features/memory_manager/memory_manager_card.dart`: memory card scaffold

## Dependencies & Forbidden Imports
- Allowed: `client_flutter/lib/core/`, `flutter_riverpod`
- Forbidden: `flutter_rust_bridge`, plaintext disk cache

## Invariants Enforced
- Clear visual distinction for quarantined (`user_verified = 0`) memories

## Tests & Gates
- Widget tests: pending F1A
