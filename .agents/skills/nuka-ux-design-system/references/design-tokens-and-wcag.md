# Design Tokens and WCAG 2.2 AA/AAA (Nuka v5.4.0)

Source of truth: `design/DESIGN_SYSTEM.md`, `assets/branding_v3/tokens.json`, and `assets/branding_v3/nuka_tokens.dart`.
For AAA-ready token targets, EU legal UX (RGPD, AI Act, CRA), and `.arb` rules, see [wcag22-aaa-and-eu-legal-ux.md](./wcag22-aaa-and-eu-legal-ux.md).

## 1. Visual Identity Decisions

- **Palette:** **Paleta A (Hielo)** - Warm cream / charcoal + organic earth + ice blue.
- **Default Theme:** **Light warm (`#F3EEE7`)**; Dark (`#0F1415`) secondary.
- **Typography (OFL-1.1 local bundled, 0 runtime fetch):**
  - Sans / Display: `Plus Jakarta Sans` (fallbacks: `Segoe UI Variable Text`, `Segoe UI`, `Roboto`, `system-ui`, `sans-serif`).
  - Mono (technical addresses/details only): `JetBrains Mono` (fallbacks: `Cascadia Code`, `SFMono-Regular`, `Consolas`, `monospace`).
- **Spacing & Radius:** Spacing `[4, 8, 12, 16, 20, 24, 32, 40]`; Radius `xs=8, sm=12, md=16, lg=20, xl=26, squircle=30, pill=999`.
- **Iconography:** **25 minimalist vector SVGs** in `assets/branding_v3/ui_icons/` (`1.8px` stroke): `book`, `chat`, `checkCircle`, `chevronDown`, `chevronRight`, `external`, `flag`, `home`, `lock`, `mic`, `monitor`, `moon`, `plus`, `refresh`, `send`, `server`, `shieldAlert`, `shieldCheck`, `sliders`, `smartphone`, `sparkles`, `stop`, `sun`, `wave`, `wifiOff`. Zero emojis, zero `U+2713`, zero `U+2014`/`U+2013`.
- **Accessibility Target (`WCAG 2.2 AA/AAA / EN 301 549`):** Commercial `Should` in F4.0 B2B; mandatory legal requirement (`EAA Dir. 2019/882`) in F4.x B2C.
- **AAA-Ready Upgrade Targets (across all surfaces incl. `surface2`):** `lightPrimary #075985`, `lightMuted #584D46`, `lightWarmAccent #6D4532`, `lightWarnFg #78350F`, `lightDangerFg #9F1239`, `lightOkFg #065F46`, `lightControlBorder #7D7067`, `darkMuted #ACBABD`, `darkWarmAccent #CE9D82`, `darkControlBorder #6E7B7D` (`>= 3.26:1` control borders across all surfaces incl. `darkSurface2`). Never use `amberAccent` / `emeraldAccent` as light text.
- **Mockup Security:** All HTML mockups under `design/` enforce strict CSP `script-src 'self'` with externalized local `.js` files (zero inline scripts).

## 2. Exact Verified WCAG 2.2 AA/AAA Contrast Ratios

### Light Theme (Default - `#F3EEE7`)

- Primary text `#231C18` / `#F3EEE7`: **14.55 : 1** (AAA)
- Secondary text `#4C4039` / `#F3EEE7`: **8.67 : 1** (AAA)
- Muted text `#70645C` / `#F3EEE7`: **4.96 : 1** (AA) | on `#FCFAF7`: **5.50 : 1** (AA)
- Primary accent `#0369A1` / `#FCFAF7`: **5.70 : 1** (AA) | on `#F3EEE7`: **5.14 : 1** (AA) | with `#FFFFFF`: **5.93 : 1** (AA) | hover `#075985` with `#FFFFFF`: **7.56 : 1** (AAA)
- User bubble `#132C3B` / `#DFF0FA`: **12.39 : 1** (AAA)
- Warm accent `#845741` / `#F3EEE7`: **5.32 : 1** (AA) | on `#FCFAF7`: **5.89 : 1** (AA)
- Semantics: Warn `#92400E` / `#FEF6E4` (**6.59 : 1**, AA) | Danger `#BE123C` / `#FFF1F2` (**5.72 : 1**, AA) | OK `#047857` / `#ECFDF5` (**5.21 : 1**, AA)

### Dark Theme (Secondary - `#0F1415`)

- Primary text `#F5F2ED` / `#0F1415`: **16.62 : 1** (AAA)
- Secondary text `#D4CEC6` / `#0F1415`: **11.88 : 1** (AAA)
- Muted text `#98A6A9` / `#0F1415`: **7.39 : 1** (AAA) | on `#1B2325`: **6.37 : 1** (AA)
- Primary accent `#38BDF8` / `#0F1415`: **8.67 : 1** (AAA) | with `#081216`: **8.84 : 1** (AAA) | hover `#5CCBFF` with `#081216`: **10.32 : 1** (AAA)
- User bubble `#EAF6FD` / `#153546`: **11.72 : 1** (AAA)
- Warm accent `#A9785E` / `#0F1415`: **4.89 : 1** (AA)
- Semantics on `#0F1415`: Warn `#FCD34D` / `warnBg` (**10.63 : 1**, AAA) | Danger `#FDA4AF` / `dangerBg` (**9.07 : 1**, AAA) | OK `#6EE7B7` / `okBg` (**10.25 : 1**, AAA)

### Mascot SVG Effects (`WCAG >= 3:1` verified)

| Effect | Light Hex | Light Ratios (`#F3EEE7` / `#F5F0E9` / `#E5DDD2`) | Dark Hex | Dark Ratios (`#0F1415` / `#1E2729` / `#111618`) |
|---|---|---|---|---|
| `fx_listen_arcs` | `#0369A1` | **5.14 / 5.23 / 4.41 : 1** | `#7DD3FC` | **11.13 / 9.14 / 10.94 : 1** |
| `fx_think_b1` | `#64748B` | **4.12 / 4.20 / 3.54 : 1** | `#94A3B8` | **7.24 / 5.95 / 7.11 : 1** |
| `fx_think_b2` | `#556578` | **5.17 / 5.26 / 4.43 : 1** | `#CBD5E1` | **12.50 / 10.27 / 12.28 : 1** |
| `fx_think_cloud` | `#475569` | **6.57 / 6.68 / 5.63 : 1** | `#E2E8F0` | **15.06 / 12.37 / 14.79 : 1** |
| `fx_sleep_zzz` | `#556578` | **5.17 / 5.26 / 4.43 : 1** | `#94A3B8` | **7.24 / 5.95 / 7.11 : 1** |
| `fx_pet_hearts` | `#E11D48` | **4.07 / 4.14 / 3.49 : 1** | `#FB7185` | **6.90 / 5.66 / 6.77 : 1** |
| `fx_shiny_sparkles` | `#B45309` | **4.35 / 4.43 / 3.73 : 1** | `#FBBF24` | **11.12 / 9.13 / 10.92 : 1** |

## 3. 1:1 Parity Mapping (`tokens.json` <-> `nuka_tokens.dart`)

- Semantic accents (`semanticAccents`): `amber` `#F59E0B` <-> `amberAccent`, `rose` `#E11D48` <-> `roseAccent`, `emerald` `#10B981` <-> `emeraldAccent`. Note that `NukaTokens.amber`/`rose`/`emerald` are WCAG AA text foreground aliases for `lightWarnFg`/`lightDangerFg`/`lightOkFg`.
- Theme tokens: `themes.light.<key>` <-> `light<Key>` and `themes.dark.<key>` <-> `dark<Key>`.
- Byte-identical Dart parity: `assets/branding_v3/nuka_tokens.dart` and `client_flutter/lib/core/theme/nuka_tokens.dart` must match byte-for-byte when both exist.
- Mascot FX: `listenArcs` <-> `fxListen{Light,Dark}`, `thinkB1` <-> `fxThink1{Light,Dark}`, `thinkB2` <-> `fxThink2{Light,Dark}`, `thinkCloud` <-> `fxThink3{Light,Dark}`, `sleepZzz` <-> `fxZzz{Light,Dark}`, `petHearts` <-> `fxPet{Light,Dark}`, `shinySparkles` <-> `fxShiny{Light,Dark}`.
- Never edit one file without updating the other and running `verify_tokens_parity_and_wcag.py`.
