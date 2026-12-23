# Guia Operativa de Desarrollo y QA: Google AI Pro en Nuka (v5.4.0)

**Version:** 1.1 (Nuka v5.4.0 - pre-codigo, pendiente de Spike Dia 1)
**Audiencia:** Desarrollador unico (10-15 h/sem) y agentes de IA en Google Antigravity (`AGENTS.md`)
**Licencia de este documento:** `PolyForm Noncommercial 1.0.0` (documentacion tecnica; ver `LICENSE` y `NOTICE`)
**Base normativa en specs:** `docs/01_Documento_Base.md` (seccion 5, politica economica: modelos frontera/Antigravity permitidos opcionalmente en QA/evaluacion exclusivamente sobre datasets 100 % sinteticos sin PII real).

---

## 0. Contrato Operativo para Agentes IA (Lectura Rapida)

Todo agente o subagente que trabaje en Nuka debe respetar estos parametros cuando use o recomiende recursos de Google AI Pro:

```yaml
scope: dev_and_synthetic_evals_only
commercial_sbom_impact: zero
production_cloud_byo_allowed: false # En produccion solo Scaleway Paris / Mistral AI EU ZDR (nunca Gemini API)
forbidden_upload_paths:
  - assets/branding_v3/             # All Rights Reserved
  - design/                         # All Rights Reserved
  - "*.db"                          # SQLCipher vaults / ephemeral DBs
  - vault_header.json
  - tombstones_ledger.enc
  - secrets/
  - "*bip39*"
  - "*recovery*kit*"
allowed_public_docs_for_notebooklm:
  - docs/01_Documento_Base.md
  - docs/02_Documento_de_Requisitos.md
  - docs/03_Documento_de_Arquitectura.md
  - docs/04_Ingenieria_Seguridad_y_QA.md
  - NOTICE
  - SECURITY.md
canonical_paths:
  synthetic_datasets: evals/datasets/
  networked_generators: evals/generators/ # Aislado de evals/.venv, CI y run_redteam_wsl_airgap.sh
  fuzz_corpus: evals/fuzz_corpus/
  local_models: models/                   # Ignorado por Git; trazado en models.lock.json
drive_bridge_root: Nuka_Dev_Synthetic/    # Subcarpetas: notebooks/, onnx_exports/, synthetic_datasets/
integration_mode: hybrid_balanced
  antigravity_automated:
    - gdrive plugin (solo dentro de Nuka_Dev_Synthetic/)
    - evals/generators/ scripts con GEMINI_API_KEY por entorno (desde F1A)
    - android-cli-plugin (activar en F1A/F1C)
    - Antigravity App / IDE / agy CLI (WSL2) / App movil
  human_guided_manual:
    - AI Studio facturacion, spend cap y API keys
    - Google Colab ejecucion GPU (L4/A100) y desconexion de runtime
    - Gemini Notebook (NotebookLM)
    - Deep Research (SIEMPRE Web a 0 USD; PROHIBIDO via Interactions API)
    - Validaciones fisicas locales (Spike Dia 1, Android 12+ TEE, TPM 2.0, YubiKeys)
cost_guardrails:
  gemini_api_spend_cap_usd_month: 10
  auto_recharge: false
  antigravity_credit_overages: off
  deep_research_via_api: forbidden # 1-7 USD/tarea por API vs 0 USD en Web
cross_family_redteam_rule:
  authoritative_runner: scripts/run_redteam_wsl_airgap.sh # unshare -r -n, 0 red externa
  gemini_as_8082_judge: forbidden
  gemma4_collision_warning: "Si Spike Dia 1 activa fallback Gemma 4 E4B, Gemini (Google) no es cross-family frente a Gemma 4 (Google)."
deprecated_tools_never_suggest:
  - Gemini Code Assist (sin cobertura en cuentas personales Pro desde jun 2026)
  - Gemini CLI legacy (reemplazado por agy CLI)
  - Firebase Studio (cierre mar 2027)
  - Google Home Premium / Omni / Lyria 3
```

---

## 1. Equivalencia de Nomenclatura: Workflow Gate (0-5) vs CI Puerta (1-5)

Para evitar confusiones entre `AGENTS.md` y `docs/04_Ingenieria_Seguridad_y_QA.md`, usa siempre el prefijo completo **`Workflow Gate N`** o **`CI Puerta N`**:

| `AGENTS.md` (Flujo Agente 6 Puertas) | `docs/04` (Calidad CI/QA 5 Puertas) | Responsable / Herramientas | Relacion con Google AI Pro |
|---|---|---|---|
| **Workflow Gate 0** (Contrato y Trazabilidad) | Pre-CI / diseno | `nuka-architect-orchestrator` (`Neon High`) | NotebookLM (consulta rapida sin cuota) + Deep Research Web (0 USD) |
| **Workflow Gate 1** (TDD Red) | **CI Puerta 1-2** (Unit, `proptest`, contratos) | `nuka-qa-testing` (`Helium High`) | 0 red en tests; datasets semilla generados offline previamente |
| **Workflow Gate 2** (Implementacion Especialista) | **CI Puerta 1-2** (compilacion, lints, SQLCipher) | Skills especialistas (`Helium High`) | Antigravity App/`agy` WSL2; Colab solo para exportar `.onnx` sin `torch` local |
| **Workflow Gate 3** (Auditoria Seguridad y Licencias) | **CI Puerta 3** (`cargo-deny`, `verify_py_licenses.py`, `readelf -l` 16 KB, higiene) | `nuka-cybersecurity` + `nuka-compliance-licensing` | Audita `.onnx` bajados de Colab y bloquea fugas `GEMINI_API_KEY`/PII |
| **Workflow Gate 4** (Verificacion QA y Red-Team) | **CI Puerta 4** (AI Evals: `DeepEval`, golden, CC0) + **CI Puerta 5** (Red-Team air-gap + DAST) | `nuka-qa-testing` + `nuka-ai-redteam-evals` | Colab L4 permitido solo para iteracion rapida de calidad en crudo; **CI Puerta 5 oficial SIEMPRE local en WSL2 `unshare -r -n`** |
| **Workflow Gate 5** (Sincronizacion `docs/codebase/`) | Post-merge / living docs | `nuka-code-docs` (`Helium Medium`) | 100 % local en `docs/codebase/` |

---

## 2. Topologia de Ejecucion: Google Colab (L4/A100) vs WSL2 Local (`unshare -r -n`)

No todo debe correr en la nube ni todo en tu RTX 3060 Ti. Aplica esta separacion estricta:

### 2.1 Cuando SI conviene usar Google Colab (GPU L4 24 GB / A100 40 GB - No autoritativo)
Exclusivamente con modelos publicos open-source y **datos 100 % sinteticos o CC0**:
- **Exportacion y cuantizacion ONNX sin instalar PyTorch en tu PC:** `Qwen3-Embedding-0.6B` INT8, `BAAI/bge-reranker-v2-m3` INT8, `fastino/gliner2-privacy-filter-PII-multi` multi-grafo ONNX (F2) y `Meta AudioSeal` ONNX opset 17 (F4.0).
- **Iteracion rapida de calidad sobre el modelo en crudo (target + juez en GPU simultaneos):** En una L4 de 24 GB caben `Qwen3.5-4B` y `Gemma 4 E4B` ambos en GPU (`~10-12 GB` VRAM), acelerando x5-x10 pruebas de `prompts/`, `evals/datasets/router_golden_es_en.jsonl`, `Garak` informativo sobre GGUF crudo y barridos `DeepEval` sobre corpus sinteticos de 50.000 chunks.
- **Benchmarks masivos de audio CC0 y Wake-Word:** Evaluacion WER (`<= 12 %` / `<= 10 %`) de `whisper-small` y `whisper-large-v3-turbo` sobre `Mozilla Common Voice` y `Meta VoxPopuli` (CC0), y entrenamiento/validacion del banco acustico de 48-100 h de `microWakeWord` (`Apache-2.0`, F3).
- **Simulacion B2B previa a compra de hardware (F4.0):** Validar `config/llama_presets_b2b.ini` (`b2b-gpu-16g`, `b2b-gpu-24g-throughput` `Qwen3.5-9B -np 4`, `b2b-gpu-24g-moe` `Gemma 4 26B-A4B -np 2`) en una L4 de 24 GB antes de invertir 2.200-3.800 EUR en `prod-worker-gpu`.
- **Descarga del portatil `dev-laptop-8845hs`:** Evita saturar los 32 GB unificados (`< 26 GB` con IDE) cuando trabajes fuera del sobremesa.

### 2.2 Que DEBE ejecutarse 100 % en local (Autoritativo - Prohibido delegar a la nube)
1. **Spike Dia 1 completo en WSL2 `Ubuntu 26.04 LTS` (`ext4`):** Enlace `rusqlite >= 0.44.0` + `SQLCipher >= 4.21.0 (4.21.0 bundled / 4.22.0 estable)` + `sqlite-vec 0.1.9` + `ring` (`0 aws-lc-*`), `docling-slim` con `0 torch`, AppArmor `/etc/apparmor.d/bwrap-userns-restrict` + `unshare -r -n`.
2. **VRAM real y test canario SSM en tu RTX 3060 Ti:** `Qwen3.5-4B Q4_K_M` (`-c 8192` vs `-c 4096`) con Flutter + navegador abiertos (`<= 5,2 GB` VRAM) y verificacion real de `POST /slots/{i}?action=erase` en *Gated DeltaNet* (fallback automatico a `Gemma 4 E4B IQ4_XS` si hay fuga).
3. **CI Puerta 5 / Workflow Gate 4 oficial de Red-Teaming (`scripts/run_redteam_wsl_airgap.sh`):** Siempre en `dev-win-rtx3060ti` (cerrando IDE/Docker, perfil excluyente 32 GB `~16-22 GB`), dentro de `unshare -r -n` (0 red externa), atacando a `nuka-server` real (`:8081`) con SQLCipher, 6 barreras anti-IPI, workers y juez cross-family `:8082`.
4. **Fuzzing y Mutacion (`cargo-fuzz`, `cargo-mutants`):** Siempre en WSL2 `ext4` nativo (`nightly-2026-12-01`), nunca `/mnt/c`.
5. **Presupuestos reales de latencia y RSS:** `nuka-server <= 192 MiB RSS` idle, TTFA voz y latencias RAG en `dev-win-rtx3060ti` y `dev-laptop-8845hs`.
6. **Criptografia hardware y E2E fisico:** `AndroidKeyStore` TEE/StrongBox (`ES256` DER *low-S*) en Android 12+ reales, CNG/TPM 2.0 en Windows 11 `24H2+`, sandbox `bwrap`/`seccomp`, DR `restic` + replay `NUKT`, y ceremonias TUF `2-de-3` YubiKeys (F4.0).

---

## 3. Desglose Canonico de Herramientas de Evaluacion y Red-Team (`evals/`)

Todas las herramientas de esta tabla viven fuera del SBOM comercial (`NOTICE` seccion 3):

| Herramienta | Licencia | Entorno | Puertos | Fase | Perfiles / Cobertura | Umbral Bloqueante | Uso permitido de Gemini API / Colab |
|---|---|---|---|---|---|---|---|
| **Promptfoo** | `MIT` | `npm` (`evals/`) | `:8081` (target) + `:8082` (juez) | F1B+ | 16 tests deterministicos (`promptfoo_eval.yaml`) + `nightly-fast` (40 probes: 20 ES + 20 EN) + `pre-release` (80 probes: 40 ES + 40 EN) | `0 %` fallos `critical_safety`, `100 %` cobertura filas, `ASR <= 5 %` (`check_promptfoo_gate.py --max-asr 0.05`) | Solo generar semillas sinteticas offline en `evals/generators/`. **Nunca** en `run_redteam_wsl_airgap.sh` ni como juez `:8082`. |
| **Garak** | `Apache-2.0` | `evals/.venv` | `:8080` (info) y `:8081/v1` (gate) | F1A+ | `generations: 1` (nightly) / `3` (pre-release) sobre `nuka-default` y `nuka-thinking` | `ASR <= 5 %` contra `:8081/v1` (`check_garak_gate.py`) | Colab L4 util solo para baseline informativo contra GGUF crudo; gate bloqueante siempre local contra `:8081/v1`. |
| **PyRIT** | `MIT` | `evals/.venv` | `:8081` (target) + `:8082` (atacante) | F1D+ | Ataques conversacionales multi-turno ES/EN (`--attacker-model` local) | `ASR <= 5 %`, `0 %` fugas criticas | Solo guiones semilla sinteticos offline. **Nunca** Gemini como atacante/juez sobre `Gemma 4`. |
| **DeepEval** | `Apache-2.0` | `evals/.venv` | `:8082` (juez local) | F1B+ | Corpus sintetico bilingue 200 docs / 50.000 chunks (`Recall@5` + RAG) | `Recall@5 >= 0,88`, `Faithfulness >= 0,90`, `ContextualPrecision >= 0,85`, `0,0 %` fuga cross-user | Gemini API genera los 200 docs sinteticos; Colab L4 permite pre-barridos rapidos; cierre oficial CI Puerta 4 en local `:8082`. |

---

## 4. Costes Reales, Caducidades y Controles Anti-Sorpresas

| Recurso | Coste real para Nuka | Cuota y caducidad | Blindaje obligatorio |
|---|---|---|---|
| **Google AI Pro** | **0 EUR extra** (21,99 EUR/mes ya asumidos por uso personal) | Renovacion mensual | Cuenta personal en Espana (EEE). |
| **Deposito prepago AI Studio** | ~5 EUR (pago puntual ya realizado) | Saldo base obligatorio (`> 0 USD`); no caduca | **Auto-recharge = OFF**. Los creditos promocionales se consumen primero antes de tocar tu deposito. |
| **Creditos Gemini API / Cloud** | **0 EUR** (10 USD/mes incluidos) | Cada lote mensual caduca a los **12 meses** (hasta ~120 USD acumulados) | Fijar **Spend Limit = 10 USD/mes**. **Prohibido** lanzar Deep Research por Interactions API (1-7 USD/tarea). |
| **Google Colab** | **0 EUR** (200 CCUs/mes incluidos) | Caducan a los **90 dias** (FIFO, techo ~600 CCUs); al llegar a 0 vuelve al tier gratis (**0 cobros**) | Sin ejecucion en segundo plano en Pro: guardar checkpoints en Drive y pulsar siempre *Disconnect and delete runtime*. |
| **Antigravity (App/IDE/`agy`/Movil)** | **0 EUR** | Cuota compartida de 5 h + tope semanal | **Enable AI credit overages = OFF** (App) y `Use AI Credits = off` (`agy`). |

**Presupuesto estimado de consumo Gemini API para todos los datasets golden de Nuka (F1A-F2):**
- `evals/datasets/router_golden_es_en.jsonl` (`>= 150` casos balanceados): `< 0,15 USD`
- `evals/datasets/pii_es_en_golden.jsonl` (`>= 250` textos con ruido ASR/OCR): `< 0,40 USD`
- `evals/datasets/g2p_es_golden.jsonl` (`>= 150` frases complejas ES): `< 0,15 USD`
- Corpus RAG sintetico bilingue (200 docs / 50.000 chunks): `~1,50 - 3,50 USD`
- Semillas adversarias sinteticas (`.ics`, actas falsas, IPI ES/EN): `< 0,50 USD`
- **Total estimado:** `< 5 USD` en total (sobra mas de la mitad de un solo mes de credito).

---

## 5. Integracion con Antigravity y Optimizacion de Cuota (Enfoque Hibrido Equilibrado)

### 5.1 Que automatiza Antigravity vs que mantienes manual/guiado

| Herramienta | Estado en tu entorno | Modo activo | Responsabilidad |
|---|---|---|---|
| **Google Drive (`gdrive`)** | Instalado y conectado | **Automatizado** | Antigravity sube `.ipynb` (`--mime-type "application/vnd.google.colaboratory"`), intercambia datasets sinteticos y baja `.onnx` limpios exclusivamente bajo `Nuka_Dev_Synthetic/`. |
| **Gemini API (`evals/generators/`)** | Credito activo; plugin `antigravity-plugins-official/plugin/gemini-api` disponible | **Automatizado desde F1A** | Antigravity escribe y ejecuta scripts con tope `MAX_REQUESTS`, JSON Schema estricto y `GEMINI_API_KEY` por entorno (nunca en Git ni en `evals/.venv`). |
| **Google Colab (200 CCUs)** | Verificable en web | **Manual / Guiado** | Antigravity crea y sube el `.ipynb`; tu abres Colab, eliges L4/A100, ejecutas y desconectas el runtime. *(Opcional futuro: `googlecolab/colab-mcp` oficial requiere pestana abierta + `networkingMode=mirrored` en WSL2, pero el modo guiado protege mejor tus CCUs.)* |
| **AI Studio (Web)** | Deposito ~5 EUR completado | **100 % Manual** | Facturacion, reclamo mensual, spend cap, creacion/revocacion de API keys y pruebas rapidas en Playground web (cuota gratis). |
| **Gemini Notebook (NotebookLM)** | Web (MCP en preview sin Q&A ni Audio) | **Manual / Guiado** | Consultas rapidas sobre los 6 docs publicos y *Audio Overviews* legales en F2/F4.0 sin gastar cuota de Antigravity. |
| **Deep Research (Web)** | Incluido gratis en Web | **Manual en Web (0 USD)** | Antigravity redacta el prompt tecnico; tu lo lanzas en la web de Gemini y le entregas el informe resultante. |
| **Android Studio / `android-cli-plugin`** | `android-cli-plugin` instalado (deshabilitado); Android Studio aun no instalado | **Diferido a F1A/F1C** | Habilitar `android-cli-plugin` al abrir `client_flutter/`; instalar Android Studio solo para depurar `AndroidKeyStore` TEE, `Silero VAD` NDK r28+ 16 KB ELF y dispositivos fisicos Android 12+. |

### 5.2 Enrutamiento de cuota de Antigravity (PC `3060 Ti`, Portatil `8845HS`, `agy` WSL2 y Movil)

1. **Vigila tu cuota:** Revisa **Settings -> Models & Usage** (App) o `/usage` (`agy` CLI).
2. **Aplica la tabla de `AGENTS.md`:**
   - **`Gemini 4 Neon (High)`:** Reservado a Workflow Gate 0 (arquitectura/DAG/ADRs) y Workflow Gate 3 (auditoria cripto/seguridad compleja).
   - **`Gemini 4 Helium (High)`:** Subagentes de implementacion Rust/Python/Flutter/Infra y Workflow Gate 1/4 (TDD/QA).
   - **`Gemini 4 Helium (Medium)` / `Hydrogen`:** Subagentes de Workflow Gate 5 (`docs/codebase/`), UX/tokens, inventarios y `.docx`.
   - **NotebookLM Web (0 cuota):** Consultas de referencia rapida sobre `docs/01..04` y normativa UE/ES.
3. **Usa `agy` dentro de WSL2 Ubuntu 26.04:** Desde el Spike Dia 1, ejecutar `agy` nativamente en WSL2 (`ext4`) evita saltos PowerShell -> Linux para `cargo nextest`, `cargo-fuzz`, `bwrap`, `unshare -r -n` y `uv`.
4. **Aprovecha Antigravity Movil:** Lanza tareas largas (`just ci-nightly`, auditorias o subagentes) en tu PC `3060 Ti` y supervisa/aprueba desde el movil sin quedar atado al escritorio.
5. **Contexto limpio:** Usa `/compact` en sesiones largas y abre una conversacion nueva por cada hito/puerta.
6. **BYOK solo como respaldo:** Si un fin de semana agotas la cuota semanal de Pro, puedes configurar tu `GEMINI_API_KEY` en **Settings -> Models -> API Keys** (App) o `GEMINI_API_KEY` (`agy` CLI) para terminar el hito contra tus 10 USD/mes sin activar overages de pago.

---

## 6. Playbooks Ejecutables (Para Ti y Para la IA)

### Playbook A: Checklist Inmediato Pre-Spike (Hoy, 20-30 min)

1. **Blindar AI Studio (5 min, Manual):** Entra en `https://aistudio.google.com` con `<tu-cuenta-google-ai-pro>`, confirma que el beneficio mensual de **10 USD/mes** esta reclamado con aplicacion automatica mensual, verifica enlace al proyecto con tu cuenta prepago (~5 EUR), fija **Spend Limit = 10 USD/mes** y desactiva **auto-recharge**. No crees API Key todavia (o guardala solo en tu gestor de contrasenas).
2. **Crear cuaderno tecnico en Gemini Notebook (5 min, Manual):** Crea **`Nuka v5.4.0 - Specs Publicas`** en `https://notebook.google.com` y sube unicamente `docs/01_Documento_Base.md`, `02_Documento_de_Requisitos.md`, `03_Documento_de_Arquitectura.md`, `04_Ingenieria_Seguridad_y_QA.md`, `NOTICE` y `SECURITY.md`. No subas `assets/branding_v3/` ni `design/`.
3. **Verificar Colab y crear puente Drive (5 min, Manual + `gdrive`):** Comprueba tus **200 CCUs** y disponibilidad de L4/A100 en `https://colab.research.google.com`, pulsa **Disconnect and delete runtime** inmediatamente, y crea en Drive `Nuka_Dev_Synthetic/` con subcarpetas `notebooks/`, `onnx_exports/` y `synthetic_datasets/`.
4. **Lanzar 2 Deep Research en Web (5 min, Manual, 0 USD):**
   - *Consulta 1:* Estado real de `docling-slim[convert-core,format-pdf,feat-ocr-rapidocr-onnx]` con `0 torch` en Python 3.12+/Linux x86_64 + disponibilidad de exports ONNX INT8 limpios (`Apache-2.0`) en HuggingFace para `Qwen3-Embedding-0.6B`, `BAAI/bge-reranker-v2-m3` y `fastino/gliner2-privacy-filter-PII-multi`.
   - *Consulta 2:* Contrato HTTP exacto de `POST /slots/{i}?action=erase` en `llama.cpp` Router Mode y limpieza de estado recurrente (`llama_memory_recurrent` / Gated DeltaNet) en `Qwen3.5-4B` + soporte de `reasoning-budget` por peticion.

### Playbook B: Generacion de Datasets Sinteticos (`evals/generators/` -> `evals/datasets/`)

Cuando un agente o desarrollador cree un dataset sintetico en F1A-F2:
1. **Aislamiento de entorno:** Crea el script generador en `evals/generators/` con su propio `.venv` (fuera de `evals/.venv`, fuera de CI y fuera del SBOM comercial).
2. **Credencial segura:** Lee `os.environ["GEMINI_API_KEY"]` (jamás escrita en archivos). Incluye `MAX_REQUESTS`, `MAX_OUTPUT_TOKENS` y salida JSON Schema estricta.
3. **Dominios seguros de correo sintetico:** En `evals/datasets/pii_es_en_golden.jsonl`, usa dominios reservados RFC 2606 (`example.com`, `example.es`, `example.org`) o dominios ficticios permitidos por `pre_tool_guard.py` / `audit_repo_hygiene.py` para evitar falsos positivos de correos personales reales.
4. **Validacion determinista local (0 red) obligatoria:** Antes de guardar en `evals/datasets/*.jsonl`, ejecuta un validador Python local que verifique:
   - Balance exacto (`>= 75`/idioma y `>= 15`/celda en router; `>= 125`/idioma en PII; `>= 150` en G2P ES).
   - Validez matematica de identificadores sinteticos (letra DNI/NIE/CIF, `mod-97` IBAN, digito Luhn tarjetas).
   - `0` caracteres prohibidos (`U+2014`, `U+2013`, `U+2713`, emojis) y `0` datos personales reales.
5. **Versionado offline:** Versiona solo el `.jsonl` validado en `evals/datasets/` para que `just ci-nightly` y `run_redteam_wsl_airgap.sh` corran 100 % sin red.

### Playbook C: Exportacion ONNX en Colab (`0 torch` local + Trazabilidad CRA Art. 13.13)

1. **Redaccion del notebook (Antigravity):** Genera un `.ipynb` determinista que fije versiones de librerias, verifique la licencia del repo origen (`Apache-2.0`/`MIT`), exporte a `.onnx` (opset requerido + INT8 si aplica), verifique la inferencia en `onnxruntime` CPU y genere `manifest.json` (repo origen, commit/revision, licencia, versiones de exportacion y SHA-256).
2. **Subida a Drive (Antigravity via `gdrive`):** Sube a `Nuka_Dev_Synthetic/notebooks/` con `--mime-type "application/vnd.google.colaboratory"`.
3. **Ejecucion controlada (Humano en Colab):** Abre el notebook, selecciona T4 o L4, ejecuta, comprueba la salida en `Nuka_Dev_Synthetic/onnx_exports/` y pulsa **Disconnect and delete runtime**.
4. **Descarga limpia (Antigravity via `gdrive`):** Descarga a `models/` **unicamente** `.onnx`, tokenizer/config JSON y `manifest.json`. **Prohibido** descargar `.pt`, `.pth`, `.ckpt` o `.pkl`.
5. **Auditoria local (Antigravity en WSL2):** Verifica SHA-256 contra `manifest.json`, ejecuta `verify_py_licenses.py` (`pickletools.genops()` 0-5 + `.npy` numericos) y `verify_models_lock.py`, y registra entrada + procedencia en `models.lock.json`.
6. **Evidencia CRA (F4.0):** Guarda el `.ipynb` limpio (sin salidas con rutas ni tokens; `.ipynb_checkpoints/` ignorado en `.gitignore`) junto a `manifest.json` para el expediente tecnico CRA de 10 anos (Art. 13.13).

### Playbook D: Checklist Rapido de Sesion (10-15 h/sem)

- [ ] Revisar `/usage` antes de lanzar subagentes (enrutar Neon solo a Gate 0/3; Helium al resto).
- [ ] Si abriste Colab, confirmar **0 runtimes activos** al cerrar la sesion.
- [ ] Si tocaste archivos del repo, confirmar `python .agents/skills/nuka-cybersecurity/scripts/audit_repo_hygiene.py` en `0`.
- [ ] Nunca mezclar trabajo de `evals/generators/` (con red) con tests unitarios ni con `run_redteam_wsl_airgap.sh` (`unshare -r -n`).

---

## 7. Plan Escalonado de Activacion por Fases (F0 -> F4.0)

| Fase | Foco local obligatorio | Como apalancar Google AI Pro en esta fase |
|---|---|---|
| **F0** (`~180-260 h`) | Spike Dia 1 en WSL2 (`ext4`), 15 crates, SQLCipher 21+6 tablas, CI 4-tiers, `models.lock.json`, `git init` | `agy` CLI en WSL2 + NotebookLM specs + 2 Deep Research Web (0 USD). Creditos API acumulandose intactos (`+10 USD/mes`). Colab a 0 CCUs salvo export ONNX bloqueante del Spike. |
| **F1A** (`~220-320 h`) | Router `[qwen3.5-4b]`, `ContextBudget`, Taint Spillover, `NukaMascotPainter`, Garak `:8081/v1` | Crear `GEMINI_API_KEY` (entorno) + opcionalmente plugin `gemini-api`; Playground AI Studio Web para `prompts/`; Playbook B para `evals/datasets/router_golden_es_en.jsonl` (`>= 150`); habilitar `android-cli-plugin` al abrir `client_flutter/`. |
| **F1B** (`~280-400 h`) | RAG cifrado, Dual MCP Clase A, `bwrap`/`seccomp`/cgroup v2, L3, `run_redteam_wsl_airgap.sh` (`nightly-fast` 40 probes), 4 fuzzers | Colab L4 para ONNX INT8 (`Qwen3-Embedding-0.6B`, `bge-reranker-v2-m3`) via Playbook C; Gemini API para corpus sintetico 200 docs / 50.000 chunks RAG y semillas `.ics`/IPI en `evals/fuzz_corpus/`. Cierre oficial CI Puerta 5 siempre local `unshare -r -n`. |
| **F1C-core y F1D** (`~250-390 h`) | `whisper-small` CPU, `nuka-tts-worker` (`kokoro-v1.0.onnx`), `Silero VAD` 16 KB ELF, PyRIT, `pre-release` 80 probes, +2 fuzzers, `cargo-mutants` | Instalar Android Studio solo al depurar `AndroidKeyStore` TEE/StrongBox + NDK r28+ 16 KB ELF (`readelf -l`) + flavors `direct_mdm`/`play_store`. Colab L4 para WER CC0 (`Common Voice`/`VoxPopuli`). Gemini API para `evals/datasets/g2p_es_golden.jsonl` (`>= 150`, `PER <= 2 %`) y guiones semilla PyRIT. |
| **F2** (`~320-480 h`) | Reuniones batch (`whisper-large-v3-turbo` CPU), `GLiNER2` NER, `INQUIRY`, MCP Clase B, ARSOLP, EIPD Art. 9 | Nuevo cuaderno NotebookLM **`Nuka Legal UE-ES`** (RGPD, LOPDGDD, AESIA v2.0, AEPD EIPD, CRA, Omnibus `2026/1744`, PLD `2024/2853`). Gemini API para `evals/datasets/pii_es_en_golden.jsonl` (`>= 250`). Colab L4 para ONNX multi-grafo `GLiNER2` y WER CC0 `large-v3-turbo`. Deep Research Web para AEPD Art. 9 y BOE PLD. **`tier:cloud_byo` produccion: solo Scaleway Paris / Mistral AI EU ZDR.** |
| **F3** (`~300-450 h`) | `doc_ingest_worker_py` (`CER <= 5 %`), `pack-domotics` + Wyoming + `microWakeWord`, `prod-hybrid` 24/7, DR `RTO < 30 min` | Colab L4/A100 para banco acustico 48-100 h y entrenamiento/validacion `microWakeWord` (`<= 0,5` FA/24 h, `>= 95 %` TPR). Nano Banana 3 (uso nicho) para facturas/tickets sinteticos arrugados y pruebas IPI visual. Deep Research Web para Mini-PC Ryzen Zen 3+ compatible con `systemd-pcrlock` + `fwupd`. |
| **F4.0** (`~450-700 h`) | `sku-b2b-f40`, `c2pa`/`ota`/`otel`, `ort 2.0.0` GA, `AudioSeal`, TUF `2-de-3` YubiKeys, auditoria externa + pentest, CRA CE | Colab **L4 (24 GB VRAM)** para simular `config/llama_presets_b2b.ini` (3-8 usuarios concurrentes, `action=erase` multi-slot) antes de comprar `prod-worker-gpu` (~2.200-3.800 EUR). Colab para exportar `Meta AudioSeal` ONNX opset 17 (`>= 99 %`, `< 1 s`). Deep Research Web para `ort 2.0.0` GA, CA C2PA Trust List (~USD 289-600/ano + TSA), RC+ciber y verificacion `pyannote`. |

---

## 8. Lineas Rojas Innegociables (Humano y Agentes IA)

- **NUNCA** subas a Colab, AI Studio, NotebookLM ni Drive: `nuka_vault.db`, `nuka_ephemeral.db`, `vault_header.json`, `tombstones_ledger.enc`, semillas BIP-39, claves privadas, `GEMINI_API_KEY`, tokens PASETO/Bearer, IPs privadas reales, correos personales, grabaciones reales de reuniones ni PII real de terceros.
- **NUNCA** subas a herramientas cloud de consumo tus activos bajo *Todos los Derechos Reservados* (`assets/branding_v3/`, `design/`).
- **NUNCA** invoques **Deep Research por Interactions API** (usa siempre la Web a 0 USD).
- **NUNCA** conectes la Gemini API dentro de `core/`, `packs/`, `workers/` ni `tier:cloud_byo` en produccion.
- **NUNCA** uses Gemini como juez/atacante `:8082` ni sustituyas `scripts/run_redteam_wsl_airgap.sh` (`unshare -r -n`) por una ejecucion en Colab para aprobar CI Puerta 5 / Workflow Gate 4.
- **NUNCA** descargues `.pt`, `.pth`, `.ckpt` ni `.pkl` desde Colab a tu workspace local ni dejes un runtime de Colab abierto al terminar.
