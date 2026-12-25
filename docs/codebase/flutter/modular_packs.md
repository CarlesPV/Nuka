# Module: `flutter/modular_packs` (`client_flutter/lib/features/modular_packs`)

- **Status:** `PRE-CODE` (UI scaffold)
- **Owner Skill:** `nuka-flutter-client`
- **Phase:** `F1B` / `F2` / `F4.0`
- **Requirements:** `RF-25`
- **ADRs:** `ADR-001`

## Responsibility
UI card for toggling runtime tenant packs, viewing SKU boundaries, and managing deterministic policy rules (`limit = 50`/`max = 100`, `<= 64` rules).

## Key Interfaces & Entry Points
- `client_flutter/lib/features/modular_packs/modular_packs_card.dart`: modular packs card scaffold

## Dependencies & Forbidden Imports
- Allowed: `client_flutter/lib/core/`, `flutter_riverpod`
- Forbidden: `flutter_rust_bridge`

## Invariants Enforced
- Reflects compile-time SKU availability (no `pack-domotics` in B2B)

## Tests & Gates
- Widget tests: pending F1B
