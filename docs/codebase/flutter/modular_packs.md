# Module: `flutter/modular_packs` (`client_flutter/lib/features/modular_packs`)

- **Status:** `G4-PASS` (`127/127` Flutter tests PASS, `88.99%` `lib/core/` / `85.93%` overall / `77.63%` `modular_packs/` cov, `0` analyzer issues)
- **Owner Skill:** `nuka-flutter-client`
- **Phase:** `F1B` Step 2B (full B2B/corporate rules F2/F4.0)
- **Requirements:** `RF-25`
- **ADRs:** `ADR-001`

## Responsibility
UI card for toggling runtime tenant packs, viewing SKU boundaries, and managing deterministic policy rules (`limit = 50`/`max = 100`, `<= 64` rules).

## Key Interfaces & Entry Points
- `client_flutter/lib/features/modular_packs/modular_packs_controller.dart`: `ModularPacksController` (fetches `/api/v1/capabilities` and manages `/api/v1/rules` CRUD, maps machine error codes to `AppLocalizations`)
- `client_flutter/lib/features/modular_packs/modular_packs_card.dart`: `ModularPacksCard` (runtime pack status, SKU boundaries, `/api/v1/rules` CRUD UI, `159` symmetric ES/EN `.arb` keys)
- `client_flutter/lib/app.dart`: eager scroll wiring for adaptive shell navigation

## Dependencies & Forbidden Imports
- Allowed: `client_flutter/lib/core/`, `flutter_riverpod`
- Forbidden: `flutter_rust_bridge`

## Invariants Enforced
- Reflects compile-time SKU availability intersected with runtime `mcp_servers_registry` state (no `pack-domotics` in B2B)
- Machine error codes mapped cleanly to localized `AppLocalizations` strings (zero raw server error reflection)

## Tests & Gates
- Widget tests: `client_flutter/test/f1b_step2b_modular_packs_test.dart` (`127/127` total Flutter tests PASS)
- Gate 3/4: `PASS` (`0` analyzer issues, `77.63%` `modular_packs/` cov, tokens/WCAG & ELF/flavor checks PASS)
