# Politica de Seguridad - Nuka (v5.4.0)

Required Notice: Copyright 2026 Carles Peiró (@CarlesPV)

## 1. Reporte Responsable de Vulnerabilidades

Si descubres una vulnerabilidad de seguridad en Nuka (criptografia, aislamiento de sandbox, SQLCipher, MCP, Prompt Injection / fuga de datos, SSRF o dependencias), **no abras un Issue publico**.

- **Canal preferente:** utiliza **GitHub Private Vulnerability Reporting** en la pestana *Security -> Advisories* del repositorio.
- **Canal alternativo:** perfil oficial de GitHub `@CarlesPV` (canal privado; sin correo electronico personal expuesto en el repositorio publico durante F0-F3).

Incluye pasos reproducibles minimos, version o commit afectado, impacto estimado y, si es posible, prueba de concepto sin datos reales de terceros.

## 2. Tiempos de Respuesta y Politica Escalonada de Parches CVE

- **Etapa Pre-Comercial (F0-F3, repositorio publico no comercial):** atencion *best-effort* sin compromiso contractual de SLA.
- **Etapa Comercial B2B (Fase 4.0+, una vez iniciada la comercializacion y conformidad CRA):**
  - **Notificacion regulatoria CRA (Reg. UE 2024/2847 - invariable por ley):** alerta temprana ENISA/CSIRT `< 24 h`, notificacion tecnica `< 72 h` e informe final `< 14 d` ante vulnerabilidades explotadas activamente o incidentes graves.
  - **Politica interna escalonada de parches CVE (Seguridad / CRA, no atribuida a NIS2):**
    - **Tier F4.0 Launch (equipo fundador / soporte NBD L-V 09:00-18:00 CET):**
      - **Critico activamente explotado (CRA, `CVSS >= 9.0`):** mitigacion/advisory `<= 72 h` / parche OTA `<= 7 dias`.
      - **Critico no explotado (`CVSS >= 9.0`):** `<= 10 dias`.
      - **Alto (`CVSS 7.0-8.9`):** `<= 21 dias`.
      - **Medio (`CVSS 4.0-6.9`):** `<= 45 dias`.
      - **Bajo (`CVSS < 4.0`):** siguiente ciclo trimestral planificado.
    - **Tier F4.0 Enterprise (activable exclusivamente tras incorporar guardia compartida / MSP):**
      - **Critico (`CVSS >= 9.0`):** mitigacion `<= 48 h`; parche OTA `<= 72 h` si vulnerabilidad activamente explotada bajo CRA / `<= 7 dias` si no explotada.
      - **Alto (`CVSS 7.0-8.9`):** `<= 14 dias`.
      - **Medio (`CVSS 4.0-6.9`):** `<= 30 dias`.
      - **Bajo (`CVSS < 4.0`):** siguiente ciclo trimestral planificado.

## 3. Versiones Soportadas

El proyecto se encuentra actualmente en Fase `F1A` activa (`v5.4.0`, pre-comercial: `F0` y `F1A` Step 1 implementados en `develop`). Una vez publicado el primer lanzamiento comercial F4.0, las ramas soportadas y sus fechas de fin de soporte (`>= 5 anos`, ceremonia TUF `2-de-3` YubiKeys) se listaran en esta seccion.

## 4. Higiene del Repositorio Publico

Queda estrictamente prohibido incluir en commits, issues o pull requests:
- Claves privadas, claves de API de desarrollo (p. ej. `GEMINI_API_KEY`), semillas BIP-39, certificados privados, tokens PASETO/Bearer, `vault_header.json`, `tombstones_ledger.enc` o bases de datos `.db`.
- Direcciones IP privadas reales, dominios internos de red domestica o datos personales reales (PII).
- Pesos de modelos binarios o archivos con serializacion insegura (`.pkl`, `.pt`, `.ckpt`, `.joblib`, `.h5`, `.hdf5`, `.keras`, `.dill`, `.cloudpickle`, `.mar`).
