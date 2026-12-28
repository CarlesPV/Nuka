# Nuka - Suite Visual Base (`design/`, v3.0)

Suite visual **100 % local y autocontenida** (maquetas estáticas de referencia visual sin servidor ni dependencias externas, con CSP estricta `script-src 'self'` y controladores `.js` locales externalizados) alineada con `docs/` **v5.4.0** y `assets/branding_v3/` para validar la experiencia UX/UI antes de iniciar el desarrollo en Flutter.

> **Alcance de estas maquetas:** los archivos HTML de `design/` son prototipos cerrados de referencia visual. Los flujos técnicos adicionales de `v5.4.0` (`llm.escalate_cloud_byo`, reconciliación `UNKNOWN_EXTERNAL_OUTCOME` vía `POST /api/v1/l3/actions/{action_id}/reconcile` hacia `RECONCILED_NOT_EXECUTED` o `EXECUTED` con firma `ES256` `nuka-l3-reconcile-v1\0`, consentimiento *opt-in* de reuniones, QR PoP + SAS + `server_confirm_otp`, `RF-26`, `FLAG_SECURE`, SSO OIDC B2B y estados `sleeping`/`error` completos) se implementan directamente en `client_flutter/`. Las fuentes OFL (`Plus Jakarta Sans` y `JetBrains Mono`) se descargarán y empaquetarán localmente en `client_flutter/assets/fonts/` al inicializar Fase 1A.
>
> **Propiedad intelectual y licencia de marca:** todos los archivos visuales, maquetas y activos de identidad en `design/` y `assets/branding_v3/` quedan bajo **All Rights Reserved** (excluidos de `PolyForm Noncommercial 1.0.0`, ver `LICENSE` y `NOTICE`).

## Base visual cerrada (v3.0 / Spec v5.4.0)

- **Paleta A (Hielo)** con **Modo Claro cálido (`#F3EEE7`) por defecto** y Modo Oscuro opcional (`tokens.json` y `nuka_tokens.dart` sincronizados 1:1).
- **Tipografía A** (`Plus Jakarta Sans` + `JetBrains Mono` solo en verificaciones técnicas, OFL local en `client_flutter/assets/fonts/` desde Fase 1A).
- **Iconografía vectorial SVG minimalista** (cero emojis, cero glifos `U+2713` y cero rayas largas/medias `U+2014`/`U+2013`).
- **4 pestañas claras:** `Inicio`, `Chat`, `Pendientes` y `Ajustes`, redactadas en lenguaje cotidiano para usuarios de 16 a 60 años.
- **Easter Egg `"Hola, Shiny"` / `"Hola Shiny"`** centrado en toda la pantalla con fondo difuminado durante 4,5 s (disparo local en texto y vía evento WSS `trigger_shiny` en voz PTT).

## Cómo abrirla

Abre `design/index.html` directamente en tu navegador (doble clic).

- `index.html` - Portada de la suite (CSP estricta `script-src 'self'`).
- `moodboard.html` + `moodboard_page.js` - Identidad visual oficial, iconografía, traducción humano/técnico y galería de Nuka.
- `wireframes.html` + `wireframes_page.js` - Wireframes Lo-Fi de las 4 pestañas en Android (9:20) y Windows 11 24H2+ (16:9).
- `demo.html` + `demo_page.js` - Demo interactiva Hi-Fi con selector Android/Windows, Claro/Oscuro y menú desplegable `Simular`.
- `nuka_mascot.js` + `nuka_design_system.css` - Rig SVG compartido, helpers `NukaUI` con `escapeHtml` y hojas de estilo de Paleta A.
- `DESIGN_SYSTEM.md` - Guía formal de diseño v3.0 (contrastes WCAG 2.2 AA/AAA verificados y flujos críticos v5.4.0).
