# Module: `flutter/nuka_mascot` (`client_flutter/lib/features/nuka_mascot`)

- **Status:** `PRE-CODE` (UI scaffold)
- **Owner Skill:** `nuka-ux-design-system`
- **Phase:** `F1A` (expanded F1B, F1C-core, F4.0)
- **Requirements:** `RF-24`
- **ADRs:** `ADR-001`

## Responsibility
Self-contained Nuka mascot home view (`CustomPainter`, 60/120 Hz, 9 states + 2 overlays, `reducedMotion` support, `"Hola, Shiny"` Easter egg).

## Key Interfaces & Entry Points
- `client_flutter/lib/features/nuka_mascot/nuka_mascot_home_page.dart`: home page scaffold

## Dependencies & Forbidden Imports
- Allowed: `client_flutter/lib/core/` (`nuka_mascot_state.dart`, `nuka_tokens.dart`)
- Forbidden: `flutter_rust_bridge`, external mascot image fetches, emojis

## Invariants Enforced
- Respects `reducedMotion` and Design System v3.0 tokens
- Zero emojis; minimal SVG UI icons only

## Tests & Gates
- Widget tests: pending F1A
