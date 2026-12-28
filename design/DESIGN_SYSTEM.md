# Nuka - Design System Base (v3.0)

> Especificación oficial previa al desarrollo en Flutter (`client_flutter/`).  
> Alineada con `docs/` v5.4.0 y `assets/branding_v3/` (`tokens.json`, `nuka_tokens.dart` con paridad 1:1, `nuka_mascot_state_machine.json`), pensada para ser **intuitiva y cercana para cualquier persona de 16 a 60 años** sin renunciar a la seguridad ni a la privacidad local. Activos visuales y marca bajo **All Rights Reserved** (ver `LICENSE` y `NOTICE`); maquetas HTML protegidas con CSP estricta `script-src 'self'` y scripts `.js` locales externalizados.

---

## 1. Decisiones Cerradas

| Aspecto | Decisión oficial |
|---|---|
| **Paleta** | **Paleta A (Hielo)** - Crema cálida / Carbón + Tierra orgánica + Azul Hielo |
| **Tema por defecto** | **Modo Claro cálido (`#F3EEE7`)**, con Modo Oscuro (`#0F1415`) disponible |
| **Tipografía** | **Par A** - `Plus Jakarta Sans` (interfaz) + `JetBrains Mono` (solo direcciones técnicas / detalles), descarga y empaquetado local OFL en `client_flutter/assets/fonts/` al inicializar Fase 1A (0 fetch en runtime) |
| **Idiomas** | **Bilingüe simétrico ES / EN** (`LanguagePack` ISO 639-1; otros idiomas en modo *best-effort* local sin TTS nativo y con bloqueo *fail-closed* de `cloud_byo`) |
| **Iconografía** | **SVG vectoriales minimalistas** exportados en `assets/branding_v3/ui_icons/` (trazo `1.8px`). **0 emojis**, **0 glifos `U+2713`** (usar `checkCircle`/`shieldCheck` SVG) y **0 rayas largas/medias (`U+2014`/`U+2013`)** en la interfaz y tokens |
| **Navegación** | **4 pestañas claras:** `Inicio`, `Chat`, `Pendientes`, `Ajustes` |
| **Mascota en Inicio** | Respirando libremente sobre el fondo claro (`showBackground: false`) |
| **Easter Egg (`"Hola, Shiny"` / `"Hola Shiny"`)** | **Overlay centrado con fondo difuminado** (`4,5 s`, disparo local en texto y vía evento servidor WSS `trigger_shiny` en voz PTT; cierre al tocar fuera o `Escape` sin disparar `petting` ni tapar `offline`/`error`) |
| **Lenguaje** | **100 % cotidiano** + enlace discreto *"Ver detalles técnicos"* (sin ocultar avisos de seguridad obligatorios) |
| **Accesibilidad (`WCAG 2.2 AA/AAA / EN 301 549`)** | Cumplimiento estricto `WCAG 2.2 AA` + objetivo `AAA` en Paleta A "Hielo" (`controlBorder >= 3:1`, foco visible `>= 2px`, TalkBack/NVDA/Narrator, escalado `200%`, `reducedMotion`, diseno adaptativo movil/tablet/Win11), requisito `EAA Dir. 2019/882` |

---

## 2. Contraste WCAG 2.2 AA/AAA Verificado Matematicamente

### Modo Claro (Por defecto - `#F3EEE7`)
- **Texto principal / Fondo (`#231C18` / `#F3EEE7`):** **14,55 : 1** (AAA)
- **Texto secundario / Fondo (`#4C4039` / `#F3EEE7`):** **8,67 : 1** (AAA) · sobre `surface2` `#E3DAD0`: **7,24 : 1** (AAA)
- **Atenuado / Fondo (`#584D46` / `#F3EEE7`):** **7,09 : 1** (AAA) · sobre tarjeta `#FCFAF7`: **7,86 : 1** (AAA) · sobre `surface2` `#E3DAD0`: **5,93 : 1** (AA)
- **Acento / Tarjeta (`#075985` / `#FCFAF7`):** **7,26 : 1** (AAA) · sobre `#F3EEE7`: **6,55 : 1** (AA) · sobre `surface2` `#E3DAD0`: **5,48 : 1** (AA) · con texto blanco `#FFFFFF`: **7,56 : 1** (AAA) · hover `#0C4A6E` con blanco: **9,46 : 1** (AAA)
- **Burbuja usuario (`#132C3B` / `#DFF0FA`):** **12,39 : 1** (AAA)
- **Acento calido (`#6D4532` / `#F3EEE7`):** **7,14 : 1** (AAA) · sobre `#FCFAF7`: **7,91 : 1** (AAA) · sobre `surface2`: **5,97 : 1** (AA)
- **Semanticos (Aviso / Peligro / OK):** `#78350F` sobre `#FEF6E4`: **8,43 : 1** (AAA) · `#9F1239` sobre `#FFF1F2`: **7,30 : 1** (AAA) · `#065F46` sobre `#ECFDF5`: **7,29 : 1** (AAA)
- **Borde de control interactivo (`controlBorder` `#7D7067`, WCAG 2.2 SC 1.4.11 >= 3:1):** sobre `#F3EEE7`: **4,15 : 1** · sobre `#FCFAF7`: **4,60 : 1** · sobre `surface2` `#E3DAD0`: **3,47 : 1** (PASS en todas las superficies)

### Modo Oscuro (Secundario - `#0F1415`)
- **Texto principal / Fondo (`#F5F2ED` / `#0F1415`):** **16,62 : 1** (AAA)
- **Texto secundario / Fondo (`#D4CEC6` / `#0F1415`):** **11,88 : 1** (AAA)
- **Atenuado / Fondo (`#ACBABD` / `#0F1415`):** **9,29 : 1** (AAA) · sobre `#1B2325`: **8,00 : 1** (AAA) · sobre `surface2` `#222C2F`: **7,15 : 1** (AAA)
- **Acento / Fondo (`#38BDF8` / `#0F1415`):** **8,67 : 1** (AAA) · con texto `#081216`: **8,84 : 1** (AAA) · hover `#5CCBFF` con `#081216`: **10,32 : 1** (AAA)
- **Burbuja usuario (`#EAF6FD` / `#153546`):** **11,72 : 1** (AAA)
- **Acento calido (`#CE9D82` / `#0F1415`):** **7,75 : 1** (AAA) · sobre `#171E20`: **7,06 : 1** (AAA) · sobre `#1B2325`: **6,68 : 1** (AA) · sobre `surface2`: **5,97 : 1** (AA)
- **Semanticos sobre canvas `#0F1415`:** `#FCD34D` sobre `warnBg`: **10,63 : 1** (AAA) · `#FDA4AF` sobre `dangerBg`: **9,07 : 1** (AAA) · `#6EE7B7` sobre `okBg`: **10,25 : 1** (AAA)
- **Borde de control interactivo (`controlBorder` `#6E7B7D`, WCAG 2.2 SC 1.4.11 >= 3:1):** sobre `#0F1415`: **4,24 : 1** · sobre `#171E20`: **3,86 : 1** · sobre `surface2` `#222C2F`: **3,26 : 1** (PASS en todas las superficies)

### Efectos SVG de la Mascota Nuka (`WCAG >= 3:1` verificado en claro, base squircle `#E5DDD2` y oscuro)
| Efecto | Modo Claro (`#F3EEE7` / `#F5F0E9` / `#E5DDD2`) | Ratios Claro | Modo Oscuro (`#0F1415` / `#1E2729` / `#111618`) | Ratios Oscuro |
|---|---|---|---|---|
| `fx_listen_arcs` | `#0369A1` | **5,14 / 5,23 / 4,41 : 1** | `#7DD3FC` | **11,13 / 9,14 / 10,94 : 1** |
| `fx_think_b1` | `#64748B` | **4,12 / 4,20 / 3,54 : 1** | `#94A3B8` | **7,24 / 5,95 / 7,11 : 1** |
| `fx_think_b2` | `#556578` | **5,17 / 5,26 / 4,43 : 1** | `#CBD5E1` | **12,50 / 10,27 / 12,28 : 1** |
| `fx_think_cloud` | `#475569` | **6,57 / 6,68 / 5,63 : 1** | `#E2E8F0` | **15,06 / 12,37 / 14,79 : 1** |
| `fx_sleep_zzz` | `#556578` | **5,17 / 5,26 / 4,43 : 1** | `#94A3B8` | **7,24 / 5,95 / 7,11 : 1** |
| `fx_pet_hearts` | `#E11D48` | **4,07 / 4,14 / 3,49 : 1** | `#FB7185` | **6,90 / 5,66 / 6,77 : 1** |
| `fx_shiny_sparkles` | `#B45309` | **4,35 / 4,43 / 3,73 : 1** | `#FBBF24` | **11,12 / 9,13 / 10,92 : 1** |

---

## 3. Mapeo de Navegación y Flujos Críticos (4 pestañas -> 6 módulos `client_flutter/lib/features/`)

| Pestaña visible | Módulos Flutter asociados | Notas de seguridad y flujos obligatorios |
|---|---|---|
| **Inicio** | `nuka_mascot/` | Mascota libre (`showBackground: false`), `reducedMotion`, `backgroundThrottle`, `petting` bloqueado en 7 estados (incl. `thinking`), estado `waiting_approval (5)` agrupando colas `PENDING_REVIEW` y `WAITING_DATA` (`INQUIRY`). |
| **Chat** | `assistant_chat/` | Aviso transparente de IA (Art. 50 EU AI Act), botón `Reportar` conectado a `POST /api/v1/reports/ai-abuse`, `Empezar chat limpio` (`Fork Clean Context`), separador `TERCEROS` / `TAINT_SPILLOVER`, modal de **consentimiento explícito *opt-in* en reuniones** (`consent_mode`, `diarization_enabled = 0` por defecto), aviso *best-effort* de idiomas y **strip total de bloques `<think>...</think>`** antes de UI. |
| **Pendientes** | `approvals_inbox/` | **Siempre visibles:** alerta `TAINTED`/externo (incl. `search.query` elevada), dirección real Punycode (`xn--`), diff visual RFC 7396 de edición (`HTTP 422` ante PII en `cloud_byo`/`search.query` y ante CRLF/URIs peligrosos o destinatarios inmutables en todas las acciones), tarjeta **`llm.escalate_cloud_byo`** (F2 *Should*, cuota por defecto `0 EUR/día`: resumen de entidades redactadas + visor desplegable de prompt redactado + TTL `<= 15 min`), tarjeta de reconciliación manual **`UNKNOWN_EXTERNAL_OUTCOME`** (`POST /api/v1/l3/actions/{action_id}/reconcile` hacia `RECONCILED_NOT_EXECUTED` o `EXECUTED` con firma hardware `ES256` bajo dominio `nuka-l3-reconcile-v1\0`, sin reintento ciego L3) y *Verificado en tu dispositivo* (`FLAG_SECURE` activo). |
| **Ajustes** | `modular_packs/`, `memory_manager/`, `system_audit/` | Subvistas simples para *Qué recuerda Nuka*, **emparejamiento QR PoP + verificación fuera de banda de SAS 6 dígitos + `server_confirm_otp`** (código efímero mostrado solo en servidor), y *Estado de tu servidor (`RF-26`)* (monotónico `audit_epoch_seals`, `dr-challenge`/`dr-ack`, aviso `UNVERIFIED_OFFLINE`, **badge de política CRL air-gap `crl_max_age_days > 30`** y aviso Doze `play_store`), preservando `FLAG_SECURE` en vistas sensibles. |

---

## 4. Traducción de Lenguaje Técnico -> Cotidiano

| Interno (backend / docs) | Texto visible | Detalle técnico |
|---|---|---|
| `system_marker` + `TERCEROS` / `ephemeral` | *"A partir de aquí hay contenido externo · protegido"* | En aviso de privacidad |
| `Fork Clean Context` | *"Empezar chat limpio"* | Sin heredar mensajes ni resumen |
| `L3_ACTION_REQUIRED` + `ES256` | *"Pendientes"* -> *"Confirmar acción..."* · **Confirmar** | JSON/hash/ES256 tras *"Ver detalles técnicos"* |
| `UNKNOWN_EXTERNAL_OUTCOME` | *"Comprobar estado antes de repetir"* | Reconciliación manual con `external_idempotency_key` (0 reintento ciego) |
| `target_ascii_punycode` confusable | *"¡Ojo! Esta dirección web parece imitar a..."* + dirección real | **Siempre visible** |
| `PTT` + `Silero VAD` + `barge-in` | **Mantener para hablar** · **Manos libres** · **Detener** (contextual) | - |
| `<think>...</think>` (strip 100 % en backend) | Indicador neutro *"Pensando..."* (y enlace *"Ver qué consulté"* solo con trazas limpias de herramientas, nunca tokens `<think>` crudos) | `0` fugas `<think>` en persistencia y UI |
| `reducedMotion` | *"Reducir animaciones"* (`animation: none; transition: none`) | En Ajustes |
