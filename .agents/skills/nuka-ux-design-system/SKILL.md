---
name: nuka-ux-design-system
description: Governs Nuka's Design System v3.0 (Palette A "Hielo"), 1:1 token parity between `tokens.json` and `nuka_tokens.dart`, WCAG 2.2 AA/AAA contrast, EAA/EN 301 549 & EU legal UX, the native `CustomPainter` mascot state machine, SVG iconography, CSP-hardened mockups, and everyday ES/EN security UX copy. Use when modifying `design/`, `assets/branding_v3/`, UI tokens, mascot states, or user-facing strings.
---

# Nuka UX & Design System Skill

Domain owner for visual tokens, accessibility (`WCAG 2.2 AA/AAA`, `EAA Dir. 2019/882`, `EN 301 549`), native mascot specification, and human-friendly ES/EN security UX under Nuka v5.4.0. All brand and mascot assets (`assets/branding_v3/`, `design/`) are **All Rights Reserved**.

## Scope & Boundaries

**Owns:**
- `design/DESIGN_SYSTEM.md`, HTML/CSS/JS mockups (CSP `script-src 'self'`), and `assets/branding_v3/` (`tokens.json`, `nuka_tokens.dart`, `nuka_mascot_state_machine.json`, 25 SVG icons in `ui_icons/`).
- Palette A (Ice) light default (`#F3EEE7`) / dark (`#0F1415`), `Plus Jakarta Sans` + `JetBrains Mono` (OFL local), exact WCAG 2.2 AA/AAA contrast verification across all surfaces including `surface2` and `controlBorder`.
- Native `CustomPainter` + `AnimationController` mascot spec (`0..8` + `petting` + `shiny`, `blockingStates`, `reducedMotion`, `backgroundThrottle`).
- Everyday ES/EN copy (ages 16-60) + *"Ver detalles técnicos"* disclosure pattern and mandatory always-visible security warnings.

**Does NOT own (delegate to peer skills):**
- Flutter Riverpod wiring, platform channels, `FLAG_SECURE`, or `ES256` signing (`nuka-flutter-client`).
- Backend `<think>` stripping, taint tracking, or API contracts (`nuka-rust-core`, `nuka-ai-python-voice`).
- Legal/IP review of `NOTICE` or EAA compliance memos (`nuka-compliance-licensing`).

## Mandatory Workflow & Gate Responsibilities

1. **Gate 0 Contract:** Keep `designSystemVersion: 3.0.0` and `specVersion: 5.4.0` synchronized across `tokens.json`, `nuka_tokens.dart`, and `nuka_mascot_state_machine.json`.
2. **Gate 1 TDD Red:** Define contrast assertions (`>= 4.5:1` text, `>= 3:1` mascot FX), mascot precedence tests, and zero-forbidden-Unicode checks before UI changes.
3. **Gate 2 Implementation:** Never introduce Rive, `.so` EGL deps, runtime font fetches, emojis, `U+2014`, `U+2013`, `U+2713`, or raw `<think>` tokens.
4. **Gate 3 & 4 Handoff:** Run `verify_tokens_parity_and_wcag.py` and verify copy never hides mandatory security disclosures behind expandable technical links.

## Progressive Disclosure References

- [Design Tokens and WCAG](./references/design-tokens-and-wcag.md): Palette A Ice light/dark hex tables, AAA-ready targets & `controlBorder`, mascot `fx_* >= 3:1`, OFL fonts, 25 SVG icons (`1.8px`), `tokens.json` <-> `nuka_tokens.dart` parity, CSP `script-src 'self'`.
- [WCAG 2.2 AAA and EU Legal UX](./references/wcag22-aaa-and-eu-legal-ux.md): AAA-ready Palette A targets (`surface2` / `controlBorder`), `amberAccent`/`emeraldAccent` light-text ban, mascot fur integrity, RGPD Art. 15/17/20 plain UX, EU AI Act Art. 50 screen-reader parity, CRA update/EOL status, ES/EN `.arb` standards.
- [Mascot State Machine](./references/mascot-state-machine.md): Native `CustomPainter` contract (0 Rive / 0 `.so` EGL), states `0..8` + `petting`/`shiny`, precedence, `blockingStates` (incl. `thinking`), `reducedMotion`, `backgroundThrottle`, `"Hola, Shiny"` 4.5 s overlay.
- [Everyday Copy and Security UX](./references/everyday-copy-and-security-ux.md): Everyday ES/EN vocabulary for ages 16-60, *"Ver detalles técnicos"*, always-visible security disclosures (Art. 50, `TERCEROS`, Punycode, `UNKNOWN_EXTERNAL_OUTCOME`, `llm.escalate_cloud_byo`), RGPD/CRA copy, zero `<think>`, zero emojis/dashes.
- [verify_tokens_parity_and_wcag.py](./scripts/verify_tokens_parity_and_wcag.py): Parses `assets/branding_v3/tokens.json` and `nuka_tokens.dart` (plus byte-identical `client_flutter/lib/core/theme/nuka_tokens.dart`) for 1:1 parity, checks WCAG 2.2 contrast across all surfaces incl. `surface2` & `controlBorder`, validates `nuka_mascot_state_machine.json`, checks 25 SVG icons, and audits `design/` HTML CSP + `.arb` forbidden Unicode.

## Verification Checklist

- [ ] Run `python .agents/skills/nuka-ux-design-system/scripts/verify_tokens_parity_and_wcag.py --repo-root .` with exit code `0`.
- [ ] Confirm 100% 1:1 hex parity between `tokens.json` and `nuka_tokens.dart`.
- [ ] Confirm every `fx_*` mascot effect passes `>= 3:1` against light (`#F3EEE7`/`#F5F0E9`/`#E5DDD2`) and dark (`#0F1415`/`#1E2729`/`#111618`).
- [ ] Confirm `blockingStates` includes all 7 states (`offline`, `error`, `listening`, `speaking`, `thinking`, `waiting_approval`, `shiny`).
- [ ] Confirm all `design/*.html` declare strict CSP `script-src 'self'` with externalized `.js`.
- [ ] Confirm zero emojis, zero `U+2014`, zero `U+2013`, and zero `U+2713` across `design/`, `assets/`, and UI copy.
