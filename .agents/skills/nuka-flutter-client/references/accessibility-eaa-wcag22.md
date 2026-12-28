# Accessibility: EAA (Dir. 2019/882), EN 301 549, and WCAG 2.2 AA/AAA in Flutter

Source of truth: `design/DESIGN_SYSTEM.md`, `docs/02_Documento_de_Requisitos.md` (`RLEG-10`), and `.agents/skills/nuka-ux-design-system/references/wcag22-aaa-and-eu-legal-ux.md`.

Accessibility (`EAA Dir. 2019/882` / `EN 301 549` / `WCAG 2.2 AA` baseline, `AAA`-ready contrast where feasible) is a commercial `Should` in F4.0 B2B and a mandatory legal requirement in F4.x B2C. Build it into `client_flutter/` from F1A so retrofits are avoided.

## 1. Screen Readers: TalkBack (Android) & NVDA / Narrator (Windows 11)

- Use explicit `Semantics` properties across custom controls and status badges:
  - `label`: concise ES/EN purpose (localized via `.arb`, never internal IDs or raw hashes).
  - `hint`: action outcome when not obvious (e.g., *"Activa la escucha por voz mientras mantienes pulsado"*).
  - `value`: dynamic state (e.g., *"5 acciones pendientes"*, *"Conectado"*).
  - `header: true`: mark section titles and modal headings so rotor/heading navigation works.
  - `button: true`, `toggled`, `checked`, `selected`: reflect exact interactive semantics.
  - `liveRegion: true`: announce incoming assistant turns, `TAINTED` / `TERCEROS` boundaries, `UNVERIFIED_OFFLINE`, and L3 errors.
- Group composite tiles with `MergeSemantics` (e.g., icon + title + subtitle in one focus stop).
- Hide purely decorative icons/dividers with `ExcludeSemantics`.
- Use `SemanticsService.announce(message, TextDirection.ltr)` sparingly for transient state changes (e.g., barge-in stopped, recording cancelled, SAS copied).
- Never rely solely on color to communicate state (`PENDING_REVIEW`, `TAINTED`, `ERROR`, `OK`, `UNVERIFIED_OFFLINE`): pair every color with an SVG icon and explicit text label.

## 2. Accessible `CustomPainter` Mascot (`NukaMascotPainter`)

- Expose semantic state either via `CustomPainter.semanticsBuilder` or a wrapping `Semantics(label: ..., value: ..., liveRegion: ...)` widget so TalkBack and NVDA/Narrator announce the active mascot state (`idle`, `listening`, `thinking`, `speaking`, `happy`, `waiting_approval`, `offline`, `sleeping`, `error`, `petting`, `shiny`).
- Respect reduced motion: check `MediaQuery.disableAnimationsOf(context)` combined with the user setting *"Reducir animaciones"* (`reducedMotion`). Render static poses with zero idle loop animation when enabled.
- When `petting` is blocked (`blockingStates` includes all 7 states: `offline`, `error`, `listening`, `speaking`, `thinking`, `waiting_approval`, `shiny`), ensure semantic traits reflect non-interactive status or explain why interaction is paused.

## 3. Windows 11 Keyboard Navigation & Focus Visibility (`WCAG 2.4.11` / `2.4.13`)

- Structure tab shells, two-pane layouts, and modals with `FocusTraversalGroup` and explicit `FocusTraversalOrder` (logical reading order, trapping focus inside open modal dialogs and restoring focus on close).
- Wire `Shortcuts` and `Actions` for core desktop navigation:
  - `Ctrl+1`..`Ctrl+4`: switch between `Inicio`, `Chat`, `Pendientes`, `Ajustes`.
  - `Escape`: close active modal/sheet, cancel transient dialog, or trigger barge-in stop where active.
  - `Enter` / `Space`: activate focused buttons/tiles.
- Render a clearly visible keyboard focus indicator driven by `WidgetState.focused`:
  - Thickness **`>= 2px`** (`BorderSide` / `BoxDecoration` outline).
  - Contrast **`>= 3:1`** against adjacent background surfaces (`WCAG 2.4.11` Focus Not Obscured & `2.4.13` Focus Appearance).
  - Do not clip focus rings inside scroll views or `overflow` boxes.

## 4. Text Scaling, Reflow, Targets, & High Contrast

- **200% Text Scaling & Reflow (`WCAG 1.4.4` / `1.4.10`):**
  - Read `MediaQuery.textScalerOf(context)` cleanly; **strictly BAN `TextScaler.noScaling`** anywhere under `client_flutter/lib/`.
  - Avoid fixed-height containers around text; use `Flexible`, `Expanded`, `Wrap`, and scrollable layouts so `200%` scaling causes zero overflow errors and zero horizontal scrolling on portrait phone widths (`320-360 dp`).
- **Touch/Pointer Targets & Non-Drag Alternatives (`WCAG 2.5.7` / `2.5.8`):**
  - Minimum interactive target size **`48x48 dp`** (exceeds WCAG 2.2 AA `24x24` and aligns with Material/Android guidelines).
  - Provide single-tap / keyboard button alternatives for every drag, swipe, or press-and-hold interaction (e.g., PTT *"Mantener para hablar"* paired with toggle *"Manos libres"* and explicit *"Detener"* button).
- **High Contrast Mode:**
  - Honor `MediaQuery.highContrastOf(context)` and configure `MaterialApp.highContrastTheme` / `highContrastDarkTheme` using crisp `>= 3:1` control borders (`lightControlBorder` / `darkControlBorder`) and strong foregrounds.

## 5. Automated Accessibility Testing (`flutter test`)

Include accessibility checks in widget tests for every screen/component in `client_flutter/test/`:

```dart
final SemanticsHandle handle = tester.ensureSemantics();
await tester.pumpWidget(buildSubject());
await expectLater(tester, meetsGuideline(androidTapTargetGuideline));
await expectLater(tester, meetsGuideline(labeledTapTargetGuideline));
await expectLater(tester, meetsGuideline(textContrastGuideline));
handle.dispose();
```

Also verify:
- Zero overflow exceptions at `MediaQueryData(textScaler: TextScaler.linear(2.0))`.
- Static mascot rendering when `MediaQueryData(disableAnimations: true)`.
- Tab traversal reaches every interactive control on Windows desktop viewport sizes (`>= 1024x700`) with `Ctrl+1..4` and `Escape` working deterministically.
- Security disclosures (`TERCEROS`, Punycode `xn--`, AI Act Art. 50 notice, `UNVERIFIED_OFFLINE`) remain present in the semantics tree without requiring expansion of *"Ver detalles tecnicos"*.
