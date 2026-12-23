# Guia de Contribucion - Proyecto Nuka (v5.4.0)

Required Notice: Copyright 2026 Carles Peiró (@CarlesPV)

## 1. Modelo de Propiedad Intelectual y Politica de Contribuciones (Autor Unico)

Nuka se publica como repositorio *source-available* bajo licencia **PolyForm Noncommercial 1.0.0** (uso no comercial de codigo y documentacion tecnica; los activos de marca y mascota en `assets/branding_v3/` y `design/` permanecen bajo **Todos los derechos reservados**, ver `NOTICE`) con el objetivo futuro de ofrecer una **Licencia Comercial B2B** independiente a empresas en la Fase 4.0 y distribuir aplicaciones nativas en tiendas oficiales (Google Play, Microsoft Store y, a futuro, Apple App Store).

Para preservar una cadena de titularidad 100 % limpia y evitar fricciones legales o sobrecarga de gestion de CLA durante el desarrollo Solo-Dev:

1. **Reportes de errores y sugerencias (Issues):** bienvenidos sin requisitos adicionales.
2. **Pull Requests de codigo o documentacion: CERRADOS.** Este repositorio es mantenido exclusivamente por su titular (`Carles Peiró (@CarlesPV)`) y **no acepta Pull Requests ni colaboraciones de codigo externas**. Cualquier PR externo sera cerrado automaticamente sin fusionar; si deseas proponer una mejora o reportar un fallo, abre un Issue (o un Advisory privado si es de seguridad, ver `SECURITY.md`).

## 2. Reglas de Calidad y Seguridad del Repositorio

- **Cero secretos o PII** en commits, logs, tests o datos de ejemplo (`gitleaks` obligatorio).
- **Cero `U+2014`, `U+2013`, `U+2713` ni emojis** en `docs/`, `design/`, `assets/`, cadenas de interfaz (`client_flutter`) y archivos legales raiz.
- **Cero dependencias copyleft virales (`AGPL`/`GPL`/`LGPL` estatica), `CC-BY-NC`, `CC-BY-SA`, `CC-BY` o `aws-lc-*`** en el producto distribuible.
- **TDD obligatorio:** toda correccion o nueva funcionalidad incluye pruebas deterministas (`trait Clock`, sin dependencias de red) y pasa todas las puertas de CI.
