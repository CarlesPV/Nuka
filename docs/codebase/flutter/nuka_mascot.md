# Module: `flutter/nuka_mascot` (`client_flutter/lib/features/nuka_mascot`)

- **Status:** `G4-PASS` (`F1A Step 2B`, `64/64` Flutter tests PASS, `89.90%` overall line coverage, `0` analyzer issues)
- **Owner Skill:** `nuka-ux-design-system`
- **Phase:** `F1A` Step 2B (expanded F1B, F1C-core, F4.0)
- **Requirements:** `RF-24`
- **ADRs:** `ADR-001`

## Responsibility
Self-contained native Nuka mascot home view (`CustomPainter`, 60/120 Hz, 1:1 Canela suave husky geometry & palette `#84604E` / `#A8836F` / `#50372B`, 9 states + 2 overlays, `reducedMotion` support, and standalone/greeting Shiny trigger with `NukaShinyOverlay`).

## Key Interfaces & Entry Points
- `client_flutter/lib/features/nuka_mascot/nuka_mascot_painter.dart`: `NukaMascotPainter` (1:1 Canela suave husky vector painter)
- `client_flutter/lib/features/nuka_mascot/nuka_mascot_widget.dart`: animated mascot widget respecting `reducedMotion`
- `client_flutter/lib/features/nuka_mascot/nuka_shiny_overlay.dart`: `NukaShinyOverlay` celebratory overlay
- `client_flutter/lib/features/nuka_mascot/mascot_controller.dart`: Riverpod controller managing state transitions and standalone/greeting Shiny trigger
- `client_flutter/lib/features/nuka_mascot/nuka_mascot_home_page.dart`: mascot home page

## Dependencies & Forbidden Imports
- Allowed: `client_flutter/lib/core/` (`nuka_mascot_state.dart`, `nuka_tokens.dart`), `flutter_riverpod`
- Forbidden: `flutter_rust_bridge`, external mascot image fetches, emojis

## Invariants Enforced
- 1:1 Canela suave husky visual parity with approved `assets/branding_v3/` rig
- Standalone/greeting Shiny trigger activates `NukaShinyOverlay` safely without blocking UI
- Respects `reducedMotion` and Design System v3.0 tokens
- Zero emojis; minimal SVG UI icons only

## Tests & Gates
- `flutter test client_flutter/test/f1a_step2b_mascot_painter_test.dart` and `client_flutter/test/mascot_state_machine_test.dart` (`PASS`, included in `64/64` suite)
