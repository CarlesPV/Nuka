# Adaptive & Responsive Layouts (Material 3 + Windows 11 `24H2+`)

Source of truth: `design/DESIGN_SYSTEM.md`, `docs/03_Documento_de_Arquitectura.md`, and `.agents/skills/nuka-flutter-client/references/accessibility-eaa-wcag22.md`.

`client_flutter/` serves both handheld Android devices (`11+` min / `12+` dev, including foldables/tablets) and native Windows 11 `24H2+` desktop windows from one codebase. Use layout breakpoints based on **window width** (`MediaQuery.sizeOf(context).width` / `LayoutBuilder`), never hard-coded device platform checks.

## 1. Material 3 Window Size Classes

| Class | Width (`dp`) | Typical Form Factor | Navigation Shell |
|---|---|---|---|
| `Compact` | `< 600` | Phones (portrait) | Bottom `NavigationBar` (4 destinations: `Inicio`, `Chat`, `Pendientes`, `Ajustes`) |
| `Medium` | `600 - 839` | Foldables (unfolded), small tablets | `NavigationRail(labelType: NavigationRailLabelType.all)` |
| `Expanded` | `840 - 1199` | Tablets (landscape), compact desktop | `NavigationRail(labelType: NavigationRailLabelType.all)` + optional two-pane content |
| `Large` | `1200 - 1599` | Standard Windows 11 desktop | Permanent `NavigationDrawer` (or extended rail) + master-detail panes |
| `Extra-large` | `>= 1600` | Wide desktop monitors | Permanent `NavigationDrawer` + centered/constrained master-detail panes |

Always keep the 4 primary tab destinations in identical order across shells so `Ctrl+1..4` keyboard shortcuts and muscle memory match on every screen size.

## 2. Two-Pane / Master-Detail & Reading Width

- **Two-pane / Master-detail (`>= 840 dp`):**
  - `Pendientes` (`approvals_inbox/`): Left pane shows L3 queue list (`PENDING_REVIEW`, `WAITING_DATA`, `UNKNOWN_EXTERNAL_OUTCOME`); right pane shows always-visible security banners (`TAINTED`, Punycode `xn--`), RFC 7396 diff editor, *"Ver detalles tecnicos"*, and `ES256` action buttons.
  - `Ajustes` (`modular_packs/`, `memory_manager/`, `system_audit/`): Left pane shows settings categories; right pane shows active detail view (while preserving `FLAG_SECURE` on sensitive subviews).
- **Constrained reading width:**
  - Wrap `Chat` message lists, onboarding cards, and single-column forms in `ConstrainedBox(constraints: const BoxConstraints(maxWidth: 840))` centered horizontally on wide viewports so line lengths stay comfortable (`~60-85` characters).
  - Never stretch chat bubbles or security warning cards edge-to-edge across `1920 px` monitors.

## 3. Foldables & Display Features

- Respect hinge/fold areas using `MediaQuery.displayFeaturesOf(context)`.
- Use `DisplayFeatureSubScreen` (or hinge-aware split logic) for dialogs and two-pane views so L3 approval buttons, Punycode warnings, and SAS/OTP confirmation codes never straddle a physical fold or hinge.
- Preserve safe-area insets (`SafeArea`) for notches, gesture bars, and system cutouts on Android.

## 4. Windows 11 `24H2+` Desktop Ergonomics

- **Minimum window size:** Configure minimum client dimensions inside `windows/runner/win32_window.cpp` (e.g., `640x480` or `768x600` logical floor) so controls never collapse into unusable slivers when resized.
- **Hover & pointer feedback:** Provide subtle hover states (`WidgetState.hovered` / `MouseRegion`) on navigation items, list rows, icon buttons, and collapsible disclosures; show `SystemMouseCursors.click` on interactive elements.
- **Selection & context menus:** Wrap readable message text, Punycode addresses, and technical audit details in `SelectionArea` and provide right-click `ContextMenuRegion` (copy/select-all) without weakening `FLAG_SECURE` policy notes or exposing raw `<think>` tokens.
- **Scrolling & wheel support:** Show visible `Scrollbar` indicators on scrollable desktop panes (`thumbVisibility: true` on desktop list/detail panes where overflow occurs) and ensure mouse wheel + trackpad scrolling work cleanly across nested panes without scroll-lock traps.
- **Keyboard shortcuts:** Wire `Ctrl+1..4` (tab switch), `Escape` (dismiss modal/stop active action), and visible `>= 2px` / `>= 3:1` focus rings (see [accessibility-eaa-wcag22.md](./accessibility-eaa-wcag22.md)).

## 5. Responsive Verification Checklist

- [ ] Test layout rendering across `360x800` (`Compact`), `768x1024` (`Medium`), `1024x768` (`Expanded`), and `1440x900` (`Large`).
- [ ] Verify shell switches cleanly (`NavigationBar` -> `NavigationRail(labelType: NavigationRailLabelType.all)` -> permanent `NavigationDrawer`).
- [ ] Verify `200%` text scaling (`TextScaler.linear(2.0)`) causes zero `RenderFlex` overflow across all 4 tabs.
- [ ] Verify `DisplayFeatureSubScreen` / hinge handling keeps dialogs and L3 cards off foldable creases.
- [ ] Verify Windows 11 hover, `SelectionArea`, right-click context menu, visible `Scrollbar`, and `Ctrl+1..4` / `Escape` shortcuts.
