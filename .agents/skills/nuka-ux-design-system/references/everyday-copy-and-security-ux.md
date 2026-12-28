# Everyday Copy and Security UX (Nuka v5.4.0)

Source of truth: `design/DESIGN_SYSTEM.md` sections 1, 3, and 4.

## 1. Core Copy Principles

- **100% everyday ES/EN language** approachable for ages 16-60.
- **Progressive technical disclosure:** Keep security cards simple and pair technical metadata (JSON, SHA-256 hashes, `ES256` signatures) behind a discreet **"Ver detalles técnicos"** link.
- **Zero hidden risks:** Never hide mandatory security disclosures behind collapsible links.
- **Symmetric ES/EN (`LanguagePack` ISO 639-1):** Both languages have full `.arb` parity (`@key` metadata, ICU plurals, system locale with `es` fallback). Unsupported languages show a clear *best-effort* local-only notice (no native TTS, `cloud_byo` blocked).
- **Hygiene:** Zero emojis, zero `U+2014` (em-dash), zero `U+2013` (en-dash), zero `U+2713` (use `checkCircle.svg` / `shieldCheck.svg`). Use ASCII `-`.
- **Screen-Reader Parity:** See [wcag22-aaa-and-eu-legal-ux.md](./wcag22-aaa-and-eu-legal-ux.md) for TalkBack/NVDA `Semantics` rules, RGPD Art. 15/17/20 crypto-shredding copy, and CRA update/EOL status copy.

## 2. Technical -> Everyday Translation Table

| Internal Term | User-Facing Copy (ES reference) | Technical Detail Visibility |
|---|---|---|
| `system_marker` + `TERCEROS` / `ephemeral` | *"A partir de aquí hay contenido externo · protegido"* | Privacy notice |
| `Fork Clean Context` | *"Empezar chat limpio"* | Zero messages or summary inherited |
| `L3_ACTION_REQUIRED` + `ES256` | *"Pendientes"* -> *"Confirmar acción..."* / **Confirmar** | JSON / hash / `ES256` behind *"Ver detalles técnicos"* |
| `UNKNOWN_EXTERNAL_OUTCOME` | *"Comprobar estado antes de repetir"* | Manual reconcile with `external_idempotency_key` (0 blind retry) |
| `target_ascii_punycode` confusable | *"¡Ojo! Esta dirección web parece imitar a..."* + real ASCII address | **Always visible** |
| `PTT` + `Silero VAD` + `barge-in` | **Mantener para hablar** / **Manos libres** / **Detener** | Contextual |
| `<think>...</think>` (100% stripped) | Neutral *"Pensando..."* (+ *"Ver qué consulté"* only for clean tool traces) | Zero raw `<think>` tokens anywhere |
| `reducedMotion` | *"Reducir animaciones"* (`animation: none; transition: none`) | In `Ajustes` |

## 3. Mandatory Always-Visible Security Disclosures

1. **EU AI Act Art. 50 Transparency (`Chat`):** Clear AI identity notice and a `Reportar` button wired to `POST /api/v1/reports/ai-abuse`.
2. **`TERCEROS` / `TAINT_SPILLOVER` (`Chat` & `Pendientes`):** Persistent visual separator marking external/untrusted content boundaries (including elevated `search.query`).
3. **Punycode / Homoglyph Warning (`Pendientes`):** Always display the real `target_ascii_punycode` (`xn--...`) and spoof warning whenever a target resembles a known domain.
4. **`UNKNOWN_EXTERNAL_OUTCOME` Reconciliation (`Pendientes`):** Manual confirmation flow (`CONFIRMED_EXECUTED` / `CONFIRMED_NOT_EXECUTED`) signed with hardware `ES256` (`nuka-l3-reconcile-v1\0`); never offer blind one-click retry.
5. **`llm.escalate_cloud_byo` Card (`Pendientes`, F2 *Should*, default `0 EUR/day`):** Summary of redacted entities, expandable full redacted prompt viewer, and short TTL (`<= 15 min`).
6. **Meeting Explicit Opt-In Consent (`Chat`):** Modal capturing `consent_mode` before recording/transcription; note `diarization_enabled = 0` default.
7. **Server Health & Air-Gap Warnings (`Ajustes` / `RF-26`):** `UNVERIFIED_OFFLINE` warning, air-gap CRL policy badge when `crl_max_age_days > 30`, and `play_store` Doze delay notice.
8. **Sensitive Screen Flag:** Keep `FLAG_SECURE` active on `Pendientes` and sensitive `Ajustes` subviews.
9. **RGPD Art. 15/17/20 & CRA Status (`Ajustes`):** Explain crypto-shredding/`NUKT` tombstones in plain ES/EN with zero dark patterns, expose Art. 15/20 export cleanly, and display server/app version, update signature status, and security-update EOL in `Ajustes` -> *Estado de tu servidor (`RF-26`)*.
