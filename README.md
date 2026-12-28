# Nuka (v5.4.0)

Required Notice: Copyright 2026 Carles Peiró (@CarlesPV)

**Nuka** es una plataforma y asistente de Inteligencia Artificial privado, modular y multimodal, disenado bajo un enfoque *local-first* (100 % local por defecto en uso personal y desarrollo, con arquitectura preparada para despliegue **B2B On-Premise single-tenant** en Fase 4.0).

> **Estado actual:** Fase `F1A` activa (`v5.4.0`): `F0`, `F1A Step 1` (enrutador L0-L1, adaptador `llama-server`, `prompts/` fijados) y endurecimiento previo a `F1A Step 2` fusionados en `develop`.

## Principios y Arquitectura

- **Nucleo hexagonal en Rust (15 crates):** `9` crates en `core/`, `4` *Capability Packs* en `packs/` y `2` binarios dedicados en `bins/` (`nuka-tts-worker` y `nuka-gpu-gateway`), con `24` puertos (*traits*) en `nuka-ports`, `#![forbid(unsafe_code)]` y ejecucion backend 100 % sobre Linux LTS (`Ubuntu Server 26.04 LTS` / WSL2).
- **IA local y multimodal:** inferencia local sobre `llama-server` con presets separados, `ContextBudget` determinista, 3 workers Python aislados (`uv` + `bwrap`/`seccomp`/cgroup v2 sin red en kernel desde F1B), STT local (`whisper.cpp`) y TTS local (`kokoro-v1.0.onnx` en proceso dedicado).
- **Seguridad determinista y criptografia:** almacenamiento dual cifrado con `SQLCipher` (`21+6` tablas), jerarquia HKDF `nuka-<dominio>-v1\0`, 6 barreras anti-IPI con *Taint Tracking* monotonico, `SafeHttpClient` anti-SSRF de 6 perfiles y aprobaciones humanas L3 firmadas con clave hardware `ES256` (ASN.1 DER *low-S*) sobre RFC 8785 (JCS).
- **Cliente nativo y sistema de diseno:** cliente Flutter para Android 11+ y Windows 11 `24H2+`, sistema de diseno v3.0 (Paleta A "Hielo", paridad 1:1 `tokens.json` / `nuka_tokens.dart`) y mascota nativa `nuka_mascot_*` en `CustomPainter`.

## Estructura del Repositorio

- [docs/01_Documento_Base.md](docs/01_Documento_Base.md) - Vision, alcance modular, perfiles de hardware, marco legal y hoja de ruta (`DOC-BASE-001`).
- [docs/02_Documento_de_Requisitos.md](docs/02_Documento_de_Requisitos.md) - Especificacion de requisitos del sistema (`DOC-REQ-002`).
- [docs/03_Documento_de_Arquitectura.md](docs/03_Documento_de_Arquitectura.md) - Arquitectura tecnica, contratos API/WSS, DDL SQLCipher y criptografia (`DOC-ARQ-003`).
- [docs/04_Ingenieria_Seguridad_y_QA.md](docs/04_Ingenieria_Seguridad_y_QA.md) - Ingenieria, TDD determinista, seguridad, red-teaming y QA (`DOC-ING-004`).
- [docs/diagrams/](docs/diagrams/) - Diagramas de arquitectura, flujos multimodales, requisitos, seguridad y roadmap.
- [design/](design/) y [assets/branding_v3/](assets/branding_v3/) - Sistema de diseno v3.0, maquetas interactivas, tokens y activos visuales de marca y mascota.
- [AGENTS.md](AGENTS.md) y `.agents/` - Reglas globales del workspace, hooks y skills especializadas para el flujo hibrido de 6 puertas.

> Los entregables formales en formato Microsoft Word (`.docx`) no se versionan en Git; se distribuyen como adjuntos en *GitHub Releases* (ver pre-release [v5.4.0-spec](https://github.com/CarlesPV/Nuka/releases/tag/v5.4.0-spec)).

## Flujo de Ramas

- **`main`:** rama estable por defecto (protegida; solo se actualiza desde `develop` mediante Pull Request con *merge commit*).
- **`develop`:** rama principal de integracion y desarrollo activo.

## Licencia y Propiedad Intelectual

- **Codigo fuente y documentacion tecnica:** licenciados bajo **PolyForm Noncommercial License 1.0.0** (ver [LICENSE](LICENSE)). Durante las fases `F0-F3` el proyecto se desarrolla de forma estrictamente no comercial (0 oferta comercial ni monetizacion).
- **Marca, mascota y activos visuales (`assets/branding_v3/` y `design/`):** **Todos los derechos reservados** (`Copyright 2026 Carles Peiró (@CarlesPV)`), excluidos expresamente de `PolyForm Noncommercial 1.0.0` (ver [NOTICE](NOTICE)).
- **Uso comercial (Fase 4.0+):** requiere una licencia comercial independiente (ver [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)).

## Contribuciones y Seguridad

- **Contribuciones:** este repositorio acepta reportes de errores y sugerencias mediante **Issues**, pero esta **cerrado a Pull Requests externos** (ver [CONTRIBUTING.md](CONTRIBUTING.md)).
- **Reporte de vulnerabilidades:** no abras un Issue publico; sigue el procedimiento de divulgacion responsable en [SECURITY.md](SECURITY.md).
