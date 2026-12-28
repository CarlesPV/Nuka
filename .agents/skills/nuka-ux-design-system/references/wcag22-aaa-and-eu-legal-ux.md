# WCAG 2.2 AAA-Ready Palette A ("Hielo") & EU Legal UX

Source of truth: `design/DESIGN_SYSTEM.md`, `assets/branding_v3/tokens.json`, `assets/branding_v3/nuka_tokens.dart`, and `docs/02_Documento_de_Requisitos.md` (`RLEG-01`..`RLEG-13`).

## 1. AAA-Ready Token Targets (Palette A "Hielo")

Target **WCAG 2.2 AA** minimum everywhere (`>= 4.5:1` normal text, `>= 3:1` large text, UI borders, focus rings, and mascot FX) and push core foregrounds toward **AAA (`>= 7:1`)** across **all** surfaces including `surface2`:

| Token (`nuka_tokens.dart`) | Target Hex | Purpose / Contrast Goal |
|---|---|---|
| `lightPrimary` | `#075985` | AAA-ready interactive accent on light `bg`/`cardSolid`/`surface`/`surface2` |
| `lightMuted` | `#584D46` | Readable muted text across light `bg`, `cardSolid`, `surface`, and `surface2` |
| `lightWarmAccent` | `#6D4532` | Organic warm earth accent meeting AA/AAA across light surfaces |
| `lightWarnFg` | `#78350F` | Warning foreground on `lightWarnBg` and light surfaces (AAA-ready) |
| `lightDangerFg` | `#9F1239` | Danger foreground on `lightDangerBg` and light surfaces (AAA-ready) |
| `lightOkFg` | `#065F46` | Success foreground on `lightOkBg` and light surfaces (AAA-ready) |
| `lightControlBorder` | `#7D7067` | Non-text UI control border (`>= 3.26:1` across light `bg`/`cardSolid`/`surface`/`surface2`) |
| `darkMuted` | `#ACBABD` | Readable muted text across dark `bg`, `cardSolid`, `surface`, and `darkSurface2` |
| `darkWarmAccent` | `#CE9D82` | Warm accent across dark surfaces including `darkSurface2` |
| `darkControlBorder` | `#6E7B7D` | Non-text UI control border (`>= 3.26:1` across dark `bg`/`cardSolid`/`surface`/`darkSurface2`) |

### Strict Color & Asset Rules

- **Ban `amberAccent` (`#F59E0B`) and `emeraldAccent` (`#10B981`) as light text foregrounds.** Use them strictly as decorative badge/accent fills or paired with dark ink; use `lightWarnFg` (`#78350F`), `lightDangerFg` (`#9F1239`), and `lightOkFg` (`#065F46`) for light-theme text.
- **Control & focus borders:** Enforce `>= 3:1` contrast (`>= 3.26:1` target) for input outlines, checkboxes, switches, cards requiring boundaries, and keyboard focus rings (`>= 2px`, `WCAG 2.4.11` / `2.4.13`) on **every** surface including `darkSurface2`.
- **Mascot Fur Integrity (All Rights Reserved):** Never recolor or auto-filter the core mascot fur/body SVG colors inside `assets/branding_v3/`. Only adjust verified `mascotFx` overlays (`>= 3:1`) and ensure accessible `Semantics` labels accompany visual state changes.
- **Zero Color-Only Encoding:** Every semantic state (`OK`, `WARN`, `DANGER`, `TAINTED`, `OFFLINE`) pairs color with a distinct SVG icon (`assets/branding_v3/ui_icons/`) and clear text.

## 2. RGPD / LOPDGDD UX Flows (Arts. 15, 17, 20)

- **Zero dark patterns:** Data access/export (Arts. 15/20) and erasure (Art. 17) must be reachable in `Ajustes` with the same visual prominence and clarity as enabling features (no buried multi-level mazes, no confirm-shaming).
- **Crypto-shredding & `NUKT` plain explanation:** Explain in everyday ES/EN what deletion actually does without jargon dumps (put hashes/key IDs behind *"Ver detalles tecnicos"*):
  - ES: *"Borramos tus datos y destruimos su clave. Tambien guardamos una marca anonima para que una copia de seguridad antigua no pueda recuperarlos."*
  - EN: *"We erase your data and destroy its key. We also keep an anonymous marker so an older backup cannot restore it."*
- **ARSOLP privacy notice:** Remind users briefly that identifiers travel encrypted inside the request body (never in links or logs) and note legal blocks where applicable (e.g., 3-year `meeting_consent_records` retention under Art. 17.3.e RGPD / LOPDGDD Art. 78).
- **Explicit meeting consent:** Require active opt-in toggle (`consent_mode`) before any recording/transcription; clearly state speaker identification (`diarization_enabled = 0`) is off by default.

## 3. EU AI Act (`Reg. 2026/1744`) Art. 50 UX Disclosures

- **Visible + screen-reader parity:** Every AI disclosure MUST be rendered visibly on screen **and** exposed in the Flutter `Semantics` tree (`label`/`liveRegion`) so TalkBack and NVDA/Narrator announce it identically:
  - AI assistant identity (`Chat` header / first interaction, Art. 50(1)/(5)).
  - Synthetic voice / TTS playback indicator (when audio plays, from F1C-core; `AudioSeal` + `c2pa` metadata noted in F4.0).
  - `TERCEROS` / `TAINT_SPILLOVER` boundary separator marking untrusted external data.
  - Clear `Reportar` action wired to `POST /api/v1/reports/ai-abuse`.
- Never hide Art. 50 notices, Punycode (`xn--`), `TAINTED`, or `UNVERIFIED_OFFLINE` warnings inside collapsible *"Ver detalles tecnicos"* sections.

## 4. CRA (`Reg. 2024/2847`) Update & EOL Status in `Ajustes`

In `Ajustes` -> *Estado de tu servidor (`RF-26`)*, display in plain ES/EN:
- Installed app & server version, update signature verification status (TUF `2-of-3` in F4.0), and security-update support period / EOL date (when applicable to commercial F4.0 releases).
- Clear warning if updates are paused, CRL is stale (`crl_max_age_days > 30`), or device attestation is `UNVERIFIED_OFFLINE`.

## 5. ES/EN `.arb` Localization Standards

- Maintain strict 1:1 key parity between `app_es.arb` and `app_en.arb` under `client_flutter/lib/l10n/`.
- Include `@key` metadata objects (`description`, `placeholders` with types) for every non-trivial or parameterized string.
- Use ICU plural/select syntax (`{count, plural, =0{...} =1{...} other{...}}`) instead of string concatenation.
- Default locale resolution: follow system locale when supported (`es` / `en`), falling back safely to **`es`**.
- Enforce strict hygiene across all `.arb` files: zero `U+2014`, zero `U+2013`, zero `U+2713`, zero emojis (use ASCII `-` and SVG icons).
