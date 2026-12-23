# Mascot State Machine (Nuka v5.4.0)

Source of truth: `assets/branding_v3/nuka_mascot_state_machine.json` and `docs/03_Documento_de_Arquitectura.md` section 6.3.

## 1. Native Rendering Contract

- **Engine:** Native Flutter **`CustomPainter` + `AnimationController`** (`client_flutter/lib/features/nuka_mascot/nuka_mascot_painter.dart`) using `nuka_mascot_rig.svg` as geometric reference.
- **Strictly Forbidden:** Zero Rive (`rive_native`, `nuka.riv`, Rive Cadet), zero `.so` EGL dependencies, zero watermarks, 0 EUR perpetual license cost.
- **Canvas:** `140 x 140` (`squircleSizePx: 128`, `squircleRadiusPx: 30`, `headVerticalOffsetPx: 5`). Light gradient `["#F5F0E9", "#E5DDD2"]` stroke `#D4C9BC`; dark gradient `["#1E2729", "#111618"]`. Free-standing (`showBackground: false`) on `Inicio` and `shiny` overlay.
- **Accessibility & Power:**
  - `targetFrameRate`: `device_native_60_120hz`
  - `reducedMotion`: bound to `MediaQuery.disableAnimations`; disables continuous loops (`animation: none; transition: none`) and renders accessible static poses.
  - `backgroundThrottle`: pause `AnimationController` when app lifecycle is paused.

## 2. Server States (`0..8`) and Client Overlays (`petting`, `shiny`)

| ID | State | UI Label | Auto-Return | Notes |
|---|---|---|---|---|
| `0` | `idle` | `"En calma"` | - | Default breathing, blink, ear twitch. |
| `1` | `listening` | `"Escuchando"` | - | `fx_listen_arcs`, curious tilt. |
| `2` | `thinking` | `"Pensando"` | - | `fx_think_bubbles`, husky head tilt, pupils up-side. |
| `3` | `speaking` | `"Hablando"` | - | `mouth_talk`, bounce, blink. |
| `4` | `happy` | `"Contenta"` | `2500 ms` | Returns to `waiting_approval (5)` if `pending_l3_count > 0`, else `idle (0)`. |
| `5` | `waiting_approval` | `"Pendiente de ti"` | - | Aggregates `PENDING_REVIEW` and `WAITING_DATA`/`INQUIRY` queues. |
| `6` | `offline` | `"Sin conexión"` | - | Highest precedence. |
| `7` | `sleeping` | `"Descansando"` | - | Triggered by `idle_timeout_15m` (`900000 ms`) or `lopdgdd_art88_quiet_hours`. |
| `8` | `error` | `"Algo falló"` | `3000 ms` | Oneshot confused tilt; returns to `waiting_approval (5)` or `idle (0)`. |
| overlay | `petting` | `"Caricia"` | `1400 ms` on release | Local overlay; `cheek_blush` + `fx_pet_hearts`; rechecks `pending_l3_count` on release. |
| overlay | `shiny` | `"Hola, Shiny"` | `4500 ms` | Centered modal overlay, `backdropBlurPx: 12`, `showBackground: false`, `224 px`. |

## 3. Precedence & Blocking Policies

- **Strict Precedence:**
  `offline (6) > error (8) > shiny > listening (1) > speaking (3) > thinking (2) > waiting_approval (5) > petting > happy (4) > sleeping (7) > idle (0)`
- **`pettingPolicy.blockingStates` (7 states):**
  `["offline", "error", "listening", "speaking", "thinking", "waiting_approval", "shiny"]`
- **`shiny` Overlay Rules:**
  - Trigger phrases (exact, case-insensitive, strips leading/trailing punctuation, collapses whitespace): `["hola shiny", "hola, shiny"]`.
  - Channels: direct human `text` (local trigger) and `ptt` (server WSS event `trigger_shiny -> triggerShiny` post-Barrier 1). Never trigger on loose word `"shiny"`, `TERCEROS` content, or LLM output.
  - Dismissible via outside tap or `Escape` (`onEarlyDismiss: execute_autoReturnTarget_without_petting`).
  - Never masks `offline` or `error`. On return: restores interrupted active turn (`listening`/`thinking`/`speaking`), else `waiting_approval (5)` if `pending_l3_count > 0`, else `idle (0)`.

## 4. `nuka_mascot_state_machine.json` Required Top-Level Keys

`specVersion` (`"5.4.0"`), `designSystemVersion` (`"3.0.0"`), `artboard`, `stateMachine`, `canvas`, `effectsThemePalette`, `statePrecedence`, `pettingPolicy`, `autoReturnMs`, `autoReturnTarget`, `shinyPresentation`, `sleepingPolicy`, `accessibilityAndPowerPolicy`, `textTriggerNormalization`, `wssAdapterMapping`, `inputs`, `states`.
