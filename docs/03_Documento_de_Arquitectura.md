---
title: "Documento de Arquitectura del Sistema (SAD) - Nuka"
subtitle: "Arquitectura Hexagonal Rust (15 Crates: 9 Core incl. nuka-infra-common + 4 Packs + 2 Bins, 24 Traits, rustc 1.100.1 / MSRV 1.92), Stack IA 2026 0 % GPL/NC/SA, 3 Workers Python sin Red, SQLCipher Dual 21+6 Tablas sin FK Cruzadas, Contratos Cerrados y ADRs"
doc_code: "DOC-ARQ-003"
version: "5.4.0"
date: "2026-12-22"
author: "Propietario del Proyecto / Arquitectura IA"
status: "Congelado sujeto a Spike Dia 1 (Fase 0 - Edicion Definitiva Auditada v5.4.0)"
classification: "Publico - Source-Available (PolyForm Noncommercial 1.0.0; Activos Visuales Todos los Derechos Reservados)"
project: "Nuka - Plataforma de IA Modular"
summary: "Define la arquitectura hexagonal modular definitiva de Nuka v5.4.0 (Congelada sujeta a Spike Dia 1): Cargo Workspace Rust de 15 crates exactos (9 en core/ incluyendo core/nuka-infra-common con default = [] y 5 feature flags ortogonales [crypto | http-client | c2pa | ota | otel, compilando c2pa/ota/otel solo desde F4.0] y CLI unificada nuka-server admin [init-vault, revoke-device --bip39-recovery, import-crl <bundle>, backup {now|status}, restore-dr --max-epoch <128..4096>, reencrypt {start|resume}, audit-verify, kill-switch, export {et64|sbom-info}] + 4 en packs/ con feature flags SKU + 2 en bins/: nuka-tts-worker unico enlace ort =2.0.0-rc.15 -> 2.0.0 GA [Plan B Python onnxruntime] + rubato con feature c2pa rust_native_crypto en F4.0 y 0 reqwest, y nuka-gpu-gateway :8444 Ubuntu Server 26.04 LTS WireGuard + TLS 1.3 mTLS obligatorio y zero-vault-key-at-rest con 0 bip39 y 4 endpoints incl. /internal/v1/stt/transcribe; 24 traits en nuka-ports, #![forbid(unsafe_code)], test DAG cargo metadata, rustc 1.100.1 / MSRV 1.92, edition 2024, [registry] global-min-publish-age = '7 days', 0 aws-lc-sys/aws-lc-rs, feature ci-system-sqlite exclusiva de nuka-adapters-sqlcipher, SQLCipher >= 4.21.0 (4.21.0 bundled / 4.22.0 estable, evitar 5.0.0-rc.1), sqlite-vec 0.1.9 linea base estable y llama.cpp fijados, trait Clock, SafeHttpClient anti-SSRF con 6 perfiles allowlist [incl. loopback_qdrant] + re-validacion IP en redirects + pinning IP en connect y bloqueo IPv4/IPv6 ampliado, backend 100 % Linux LTS (Ubuntu Server 26.04 LTS / WSL2 Ubuntu 26.04 LTS con perfil AppArmor /etc/apparmor.d/bwrap-userns-restrict, Delegate=yes y LimitMEMLOCK=64M; Windows 11 24H2+ nativo solo cliente escritorio Flutter + llama-server Vulkan opcional 8845HS con icacls NTFS), MCP Dual (Clase A stdio_sandboxed 100 % sin red bwrap/seccomp + Clase B streamable_http_broker via SafeHttpClient OAuth 2.1 PKCE S256 RFC 9728/8414/8707), nucleo bilingue simetrico ES/EN + LanguagePack extensible (ISO 639-1, LanguageCode) con modo best-effort seguro y bloqueo fail-closed de tier:cloud_byo si pii_ner_verified = false o 'und', 3 workers Python (.venv + pyproject.toml + uv.lock + uv sync --locked --no-dev) aislados por SO sin red (rag_ner_worker_py CPU ONNX ~2,4-4,1 GB, doc_ingest_worker_py solo dev/GPU con docling-slim[convert-core,format-pdf,feat-ocr-rapidocr-onnx] + fallback 0 torch + RapidOCR + normalizacion imagen VLM, y media_batch_worker_py efimero CPU audio sherpa-onnx desactivable por tenant hasta EIPD Art. 9 con fallback permanente sin biometria y POST /api/v1/meetings/consent/withdraw; escaner pickletools.genops() 0-5 + .npy/.npz numericos sin dtype=object + bloqueo .h5/.keras/.dill/.mar/libswresample), 100 % UnifiedPush/ntfy con wake_id opaco, wake-word F3 microWakeWord (Apache-2.0), mascota Nuka en Flutter CustomPainter nativo (assets/branding_v3/nuka_mascot_* 0 EUR perpetuo, design/ v3.0 [spec v5.4.0], cache offline cifrada + FLAG_SECURE + WCAG 2.1 AA), stack IA dic 2026 con 4 ficheros preset separados (incl. config/llama_presets_b2b.ini multi-slot b2b-gpu-16g/24g-throughput/24g-moe) + ContextBudget determinista completo (-c 4096 / -c 8192) + RAG RRF k=60 chunking <= 256 tok con citas [Doc · p.X · §Y] + prompts/ versionados SHA-256 + STT whisper-small MIT CPU PTT y whisper-large-v3-turbo batch CPU en 8 GB (GPU solo B2B >= 16-24 GB) + AudioSeal overlap-add (<= 80 ms / <= 120 MiB) + tier:cloud_byo F2 Should 100 % UE soberano (Scaleway Paris ZDR + Mistral AI EU ZDR verificado), jerarquia HKDF unificada nuka-<dominio>-v1\\0 con app_aead_kek desacoplada de sqlcipher_key_epoch y nuka-aad-v1\\0, DDL dual v5.4.0 (21+6 tablas, PRIMARY KEY (tenant_id, epoch_id) con sentinela entero 0, trg_rag_chunks_no_update upgrade monotonico, trg_users_keep_last_owner_update/delete, inquiry_response_* con nuka-l3-inquiry-v1\\0 sin PROVIDE_DATA en decision, RECONCILED_NOT_EXECUTED + POST /api/v1/l3/actions/{action_id}/reconcile con nuka-l3-reconcile-v1\\0, DEAD_LETTER en las 3 colas async, sqlite3_soft_heap_limit64 >= 96 MiB, nuka-server <= 192 MiB RSS reposo, rekey copy-to-temp con sonda arranque epoch/epoch+1, REENCRYPT_ALL >= 1,25x+2x+512 MiB, ceremonia raiz TUF 2-de-3 YubiKeys + crl_signer_ed25519 air-gap), observabilidad RedactingJsonLayer + Redacted<T> + /metrics OpenMetrics + backups restic (14 d personal / 30 d B2B) y gobernanza F4.0 (repo publico no comercial PolyForm Noncommercial 1.0.0 cerrado a PRs externos, B2B single-tenant on-premise por PYME general no regulada 5-25 empleados / 3-8 concurrentes, 100 % BYO-OAuth, Jira Cloud REST API v3, multiples OWNER + OIDC SSO opcional, SLA escalonado Tier Launch/Enterprise)."
---

# 1. Visión General y Principios Arquitectónicos

## 1.1 Propósito y Consolidación Final v5.4.0 (Congelada Sujeta a Spike Día 1)

Este Documento de Arquitectura del Sistema (SAD, `v5.4.0`) materializa todos los requisitos de [DOC-BASE-001](01_Documento_Base.md) y [DOC-REQ-002](02_Documento_de_Requisitos.md) y se complementa con las prácticas de TDD determinista, fuzzing en WSL2, CI público Linux `ubuntu:26.04` 0 EUR/mes, licencias y red-teaming de [DOC-ING-004](04_Ingenieria_Seguridad_y_QA.md). La versión definitiva auditada **`5.4.0` (Congelada sujeta a Spike Día 1)** consolida las decisiones arquitectónicas cerradas (ADR-001 a ADR-010): preserva el workspace en **15 crates exactos (`9 core/ + 4 packs/ + 2 bins/`)** integrando la CLI de administración unificada como subcomando **`nuka-server admin`** (`init-vault`, `revoke-device --bip39-recovery`, `import-crl <bundle>`, `backup {now|status}`, `restore-dr --max-epoch <128..4096>`, `reencrypt {start|resume}`, `audit-verify`, `kill-switch`, `export {et64|sbom-info}`), formalizando **`ci-system-sqlite` exclusivamente en `nuka-adapters-sqlcipher`** y 5 features ortogonales en `core/nuka-infra-common` (`crypto`, `http-client`, `c2pa`, `ota`, `otel`); **unifica el 100 % del backend (`nuka-server`, 3 workers Python, `whisper.cpp`, `nuka-tts-worker`, `bin/mcp/`) en Linux LTS (`Ubuntu Server 26.04 LTS` certificado B2B; `24.04 LTS`/`Debian 13` solo compatibilidad *best-effort*/dev) tanto en Dev (WSL2 Ubuntu 26.04 LTS con perfil AppArmor `/etc/apparmor.d/bwrap-userns-restrict`, `Delegate=yes` cgroup v2, `LimitMEMLOCK=64M`, `seccomp`, `unshare -r -n` + CUDA `/dev/dxg`) como en Prod**, relegando Windows 11 `24H2+` nativo exclusivamente al cliente escritorio Flutter (`CNG/TPM 2.0 ES256`, `Win32 Authenticode` F4.0) y `llama-server` Vulkan opcional en `8845HS`; adopta repositorio público no comercial bajo **`PolyForm Noncommercial 1.0.0`** (cerrado a PRs externos en `CONTRIBUTING.md`, activos visuales `assets/branding_v3/`/`design/` bajo **Todos los derechos reservados**, licencia comercial B2B en F4.0), `[registry] global-min-publish-age = "7 days"` en Cargo 1.100+, lockfiles **`pyproject.toml` + `uv.lock` + `uv sync --locked --no-dev`**, **`SQLCipher >= 4.21.0` (`4.21.0` bundled / `4.22.0` estable)** y **`sqlite-vec 0.1.9` línea base estable**; simplifica B2B F4.0 a **despliegue *single-tenant* on-premise por PYME general no regulada (`5-25 empleados`, `3-8` usuarios activos concurrentes, 100 % BYO-OAuth, Jira Cloud REST API v3, múltiples `OWNER` + OIDC SSO opcional, SLA escalonado `Tier Launch`/`Enterprise`)** preservando `tenant_id` en el DDL; añade **`ContextBudget` determinista completo (`-c 4096` / `-c 8192`)**, **4 ficheros de presets `llama.cpp` separados** (incluyendo `config/llama_presets_b2b.ini`), pipeline **RAG RRF `k = 60` (`<= 256` tok/chunk) con citas `[Doc · p.X · §Y]`**, **`prompts/` versionados por SHA-256**, **arquitectura MCP Dual Clase A (`stdio_sandboxed`) / Clase B (`streamable_http_broker`)**, observabilidad **`RedactingJsonLayer` + `Redacted<T>` + `GET /metrics` + backups `restic` (`14 d` personal / `30 d` B2B)**; congela la **jerarquía HKDF unificada `nuka-<dominio>-v1\0`** con `app_aead_kek` desacoplada de `sqlcipher_key_epoch`, esquemas canónicos de payloads firmados, `nuka-sas-v1\0` completo y DDL atómico sin bugs (`trg_rag_chunks_no_update` upgrade monotónico, `trg_users_keep_last_owner_*`, `inquiry_response_*` con `"nuka-l3-inquiry-v1\0"`, `'RECONCILED_NOT_EXECUTED'` + `POST /api/v1/l3/actions/{action_id}/reconcile` con `"nuka-l3-reconcile-v1\0"`, `'DEAD_LETTER'` en las 3 colas async, sentinela entero `0` en `audit_epoch_seals.last_purged_audit_id`, ceremonia raíz **TUF `2-de-3` YubiKeys**); y alinea `nuka-server` reposo a **`<= 192 MiB RSS`**.

1. **Stack IA Diciembre 2026 100 % Comercial, 1 Único Preset Residente (0 Swaps), 4 Presets Separados, `ContextBudget`, RAG RRF y `models.lock.json` (0 % GPL / 0 % NC / 0 % SA / 0 % CC-BY):** Adopta **`Qwen3.5-4B` (`Q4_K_M` como defecto seguro en 8 GB VRAM; `-c 8192` con KV `q4_0`/`q8_0` priorizado en Spike Día 1 solo si `<= 5,2 GB` con Flutter + navegador, suelo `-c 4096`, `Q5_K_M` opcional, + `mmproj-Q8_0`, `-np 1`, aislamiento KV `cache-ram = 0` + `POST /slots/{i}?action=erase` *fail-closed* y `--image-max-tokens 768` en `-c 4096` / `1024` en `-c 8192`, `Apache-2.0`; auditoría/pinning de plantilla Jinja GGUF; gate bloqueante en Spike Día 1 verificando el contrato HTTP exacto de Router Mode y un test canario empírico de borrado del estado recurrente Gated DeltaNet/SSM `llama_memory_recurrent`/`gated_delta_net.cu`, con **conmutación automática a `Gemma 4 E4B` `IQ4_XS` pura atención + `-ot` PLE CPU si persiste fuga SSM**)** sobre `llama-server` Router Mode (commit/release de `llama.cpp` fijado en `models.lock.json`) con **4 archivos de presets separados**: `config/llama_presets.ini` (1 único preset residente `[qwen3.5-4b]` + fallback `[gemma4-e4b-alt]` y Hub CPU), `config/llama_presets_moe.ini` (`Gemma 4 26B-A4B` excluyente en 32 GB), **`config/llama_presets_b2b.ini`** (perfiles multi-slot F4.0 `b2b-gpu-16g`, `b2b-gpu-24g-throughput` y `b2b-gpu-24g-moe`) y `evals/llama_presets_redteam.ini` (juez `:8082`). El adaptador opcional **`tier:cloud_byo`** (F2 *Should*, default OFF, **`daily_spend_cap_eur = 0.00` / `daily_token_cap = 0`**, allowlist por defecto **100 % UE soberana: `Scaleway Generative APIs Paris` [ZDR nativo] y `Mistral AI EU` [`api.eu.mistral.ai` exigiendo `zdr_contract_attested = true`, 0 modelos `preview`]**; `Azure OpenAI EU Data Zone` relegado a `enterprise_custom_opt_in` B2B con aviso CLOUD Act) queda restringido a `PERSONAL`/`INTERNAL` con `is_tainted = 0`, `risk_level = 'L3'` y `detected_language IN ('es','en')` impuestos por `CHECK` SQL y **bloqueado en *fail-closed* si `pii_ner_verified = false` o `'und'`**. Separa **3 workers Python aislados por SO Linux sin red** (`.venv` + `pyproject.toml` + `uv.lock` + `uv sync --locked --no-dev` con hashes SHA-256 multiplataforma, `syft`/`uv export --format cyclonedx1.5` y `uv audit`; `rag_ner_worker_py` CPU ONNX `~2,4-4,1 GB`, `doc_ingest_worker_py` solo dev/GPU con `docling-slim[convert-core,format-pdf,feat-ocr-rapidocr-onnx]` + fallback `0 torch` + `max_tasks_per_child = 1`, y `media_batch_worker_py` efímero CPU audio `sherpa-onnx`, desactivado por defecto `diarization_enabled = 0` hasta EIPD Art. 9 con fallback permanente sin biometría y **delegado a `prod-worker-gpu` en B2B con fallback CPU en Hub**). En 8 GB personal F2/F3, **`whisper-large-v3-turbo` batch corre estrictamente en CPU**; STT GPU solo en `prod-worker-gpu >= 16-24 GB` B2B. Para wake-word F3 fija **`microWakeWord` (`Apache-2.0`, nativo ESPHome)**. Para TTS, **`bins/nuka-tts-worker`** es el **único crate que enlaza `ort = "=2.0.0-rc.15"`** (-> `2.0.0` GA pre-F4.0 o Plan B worker Python `onnxruntime` tras `TtsProvider` UDS) + `rubato` + `core/nuka-infra-common` (`feature = "c2pa"` `rust_native_crypto` solo desde F4.0, `0 reqwest`, `0 openssl`, `0 file_io`) con ES/EN simétricos (`kokoro-v1.0.onnx` + `voices-v1.0.bin` + `CMUdict` + G2P ES) + doble capa Art. 50(2) (`c2pa` + `Meta AudioSeal` *overlap-add* `<= 80 ms`/`<= 120 MiB` + `JSON-LD` en exportaciones de texto).
2. **Criptografía Hardware Interoperable (`ES256` DER *low-S*), Jerarquía HKDF Unificada `nuka-<dominio>-v1\0`, Atestación X.509 + TUF `2-de-3` Delegated CRL Air-Gap, Claves Ed25519 Separadas y Runbook 2 Honesto:** Emparejamiento QR con `tenant_id`, `bootstrap_token >= 128 bits` (máx. 3 intentos en `/devices/pair`, **1 intento *fail-closed* en `/confirm-sas`** + rate-limit `<= 10/min/IP`), PoP `ES256` DER *low-S* y SAS 6 dígitos **con fórmula cerrada `"nuka-sas-v1\0"` ligando `spki_sha256_primary` + `server_ed25519_audit_pubkey` y `server_confirm_otp` de 8 dígitos (TTL 120 s) fuera de banda en servidor** + endpoint `POST /api/v1/devices/{id}/confirm-sas` (`one-shot`, `host_spki_confirmed = 1`); validación **100 % offline de cadena X.509** separando `hardware_attestation_tier` (incluyendo valores futuros `APPLE_APP_ATTEST`/`SECURE_ENCLAVE` gated off en F0-F4.0) y `crl_verification_status` + **CRL oficial Android (`android_crl_bundle.json`, `max_age_days <= 30` / política air-gap `OWNER` `<= 180 d` + `nuka-server admin import-crl`) firmada por subclave delegada TUF `crl_signer_ed25519` (ceremonia raíz `2-de-3` con 3 YubiKeys hardware)**; derivación **BIP-39 Seed 512b (NFKD) -> `HKDF-SHA256` (`L = 32 B`, patrón único `nuka-<dominio>-v1\0`, salt `SHA-256("nuka-tenant-salt-v1\0" || lp(tenant_id_utf8))`)** para todas las claves con **`app_aead_kek` desacoplada de `sqlcipher_key_epoch`**, **big-endian explícito en `NUKB`/`NUKT`/AAD (`"nuka-aad-v1\0"`)**, esquemas canónicos cerrados de todos los payloads firmados (`refresh-pop`, `rotate-key`, `crl-policy`, `arsolp-dual`, `boot-unlock`, `l3-inquiry`, `l3-reconcile`), `dr-ack` acotado a `<= restored_epoch_id + 16`, DR `restore-dr --max-epoch <128..4096>`, y `REENCRYPT_ALL` reanudable (`>= 1,25x vault + 2x max_blob + 512 MiB`).
3. **Persistencia Dual SQLCipher (`rusqlite >= 0.44.0`, `SQLCipher >= 4.21.0` (`4.21.0` bundled / `4.22.0` estable), `ci-system-sqlite` solo en `nuka-adapters-sqlcipher`, `sqlite-vec 0.1.9` estable, `0 aws-lc-sys` / `0 aws-lc-rs`, `user_version = 1`) sin FK Cruzadas (21+6 Tablas):** Esquemas `0001_vault_schema.sql` (**21 tablas + 2 virtuales**) y `0001_ephemeral_schema.sql` (**6 tablas + 2 virtuales**, 100 % `TERCEROS`, 0 FK a `vault`). Endurecimiento `v5.4.0`: **`PRIMARY KEY (tenant_id, epoch_id)` en `audit_epoch_seals` con sentinela entero `0` en `last_purged_audit_id`**, **`trg_users_keep_last_owner_update/delete`**, **`CHECK (expires_at IS NULL OR expires_at > created_at)` en `tenant_keys`**, **`trg_rag_chunks_no_update` permitiendo upgrade monotónico en cascada de clasificación/taint**, **`inquiry_response_enc`/`inquiry_response_sig_es256`/`inquiry_answered_at` en ambas colas L3 (eliminando `'PROVIDE_DATA'` de `decision`)**, **estado terminal `'RECONCILED_NOT_EXECUTED'` + columnas `reconciled_*` + `POST /api/v1/l3/actions/{action_id}/reconcile`**, **estado `'DEAD_LETTER'` en las 3 colas asíncronas**, `pairing_state` en `devices`, `trg_documents_no_classification_downgrade`, metadatos de citación en `rag_chunks_meta`, `editable_fields_json '{}'`, `CHECK` `llm.escalate_cloud_byo`, lease **`EXECUTING_L3` (`120 s` def.) + `UNKNOWN_EXTERNAL_OUTCOME`**, `sqlite3_soft_heap_limit64(96 MiB)` (reposo **`<= 192 MiB RSS`**), `rekey` crash-safe copy-to-temp con sonda `{epoch, epoch+1}`, **`FTS5 unicode61 remove_diacritics 2` + `secure-delete=1`**, retención por defecto explícita y backups **`restic` (`14 d` personal / `30 d` B2B + replay tombstones, sin WORM indefinido)**.
4. **Workspace Modular de 15 Crates (`9 core/ + 4 packs/ + 2 bins/`, 24 Traits, `#![forbid(unsafe_code)]`), Backend 100 % Linux LTS, MCP Dual Clase A/B (`ADR-010`), `SafeHttpClient` (6 Perfiles) y Mascota Nativa `nuka_mascot_*` (0 EUR):** Workspace acíclico de **15 crates** y **24 traits** en `nuka-ports` con separación explícita entre composición por SKU en compilación y activación runtime por tenant/usuario. Todo el backend corre sobre **`Ubuntu Server 26.04 LTS`** (Dev en **WSL2 Ubuntu 26.04 LTS** con `/etc/apparmor.d/bwrap-userns-restrict`, `Delegate=yes`, `LimitMEMLOCK=64M`, Prod nativo Linux LTS); **Windows 11 `24H2+` nativo = cliente escritorio Flutter (+ `llama-server` Vulkan opcional en `8845HS`)**. **MCP Dual (`ADR-010`):** **Clase A `stdio_sandboxed`** (`rmcp >= 3.15.0`, 0 sockets, `bwrap`+AppArmor+`seccomp`+cgroup v2, triple pinning JCS) + **Clase B `streamable_http_broker`** (futuros MCP internos/terceros F2/F4.0 mediados por Rust `SafeHttpClient` + OAuth 2.1 PKCE S256 + RFC 9728/8414/8707 audience binding + `l3_broker_credentials` + JCS capability pinning + `is_tainted = 1` + Barrera 1). Push `UnifiedPush/ntfy` `0 EUR/mes` (WSL2 + Tailscale Free/LAN en F1B-F2 -> `prod-hub-linux` en F3) con `wake_id` opaco. Mascota Nuka en `Flutter CustomPainter` nativo (`assets/branding_v3/nuka_mascot_*`, `design/` `v3.0` [spec `v5.4.0`], 0 EUR perpetuo, `FLAG_SECURE`, WCAG 2.1 AA).
5. **Topología 24/7 (`prod-hub-linux` + `prod-worker-gpu` 100 % `Ubuntu Server 26.04 LTS`), Single-Tenant PYME F4.0, Repo Público No Comercial y Gobernanza Verificable:** Repositorio público source-available bajo **`PolyForm Noncommercial 1.0.0`** (uso comercial B2B licenciado desde F4.0). En F4.0 B2B opera en modo ***single-tenant* on-premise por PYME general no regulada (`5-25 empleados`, `3-8` concurrentes)** manteniendo `tenant_id` en el DDL. Tanto `prod-hub-linux` (Ryzen `>= 6C/12T` Zen 3+, `>= 32 GB RAM` + TPM 2.0, pico failover **`~9,7-15,9 GB`** incluyendo `Qwen3.5-2B` `~2,2 GB` *lazy*) como `prod-worker-gpu` (`>= 32 GB RAM`, `tmpfs` acotado `size=4G,noexec,nosuid,nodev` [máx. 1 job dev / 2 B2B] + swap efímero `/dev/urandom` vía `crypttab`) corren **100 % `Ubuntu Server 26.04 LTS`** (único SO certificado B2B; `24.04 LTS`/`Debian 13` solo *best-effort*/dev) con `systemd-pcrlock` + `fwupd`. `bins/nuka-gpu-gateway :8444` (mTLS + SPKI + Bearer, `zero-vault-key-at-rest`) expone 4 endpoints (`GET /internal/v1/health`, `POST /internal/v1/llm/*`, `POST /internal/v1/docs/extract`, `POST /internal/v1/stt/transcribe` con flag opcional `diarize` delegando `media_batch_worker_py` cuando `diarization_enabled = 1`). Observabilidad local vía **`RedactingJsonLayer` + `Redacted<T>` + `GET /metrics` (OpenMetrics en `:8445`)** + `otel` opcional en F4.0 + backups **`restic` (`14 d` personal / `30 d` B2B)**. En F4.0 B2B: auditoría criptográfica y pentest externo pre-GA, SLA escalonado (`Tier Launch >= 99,0 %` NBD / `Tier Enterprise >= 99,5 %` con MSP, `RPO <= 1 h`), RBAC 4 roles (`DPO = AUDITOR`, múltiples `OWNER` + OIDC SSO opcional) + ARSOLP body TLS, AI Act `2026/1744`, CRA `2025/2392` + contingencia Clase I y PLD/EAA alineados B2B/B2C.

---

# 2. Vista de Arquitectura del Sistema y Stack Tecnológico

![Figura 1: Arquitectura Hexagonal Modular de Nuka v5.4.0](diagrams/arquitectura_modular.png)

## 2.1 Stack Tecnológico Cerrado (Licencia Comercial Verificada Dic 2026 - Sujeto a Spike Día 1)

| Capa | Componente | Tecnología Definitiva (v5.4.0) | Licencia | Justificación Técnica |
| :--- | :--- | :--- | :---: | :--- |
| **Perímetro y Red** | Malla VPN + TLS + Anti-SSRF | **WireGuard (`PersistentKeepalive = 25`, MTU 1280/1420) / Headscale** *(Tailscale Free en F1B-F2 dev; SaaS solo opt-in documentado en F3+ por plano de control externo)* + **TLS 1.3 (CA privada + SPKI Pinning primario/backup con SAN IP)** + **`core/nuka-infra-common` (`feature = "http-client"`, `SafeHttpClient` anti-SSRF)** + **`bins/nuka-gpu-gateway` (`:8444` Ubuntu Server 26.04 LTS en `prod-hybrid`, mTLS + `zero-vault-key-at-rest`, 4 endpoints `/internal/v1/*`)** | BSD / MIT | 0 puertos públicos; anti-DNS rebinding TOCTOU con pinning IP en `connect`, re-validación IP en cada redirect, bloqueo IPv4/IPv6 completo (`0.0.0.0/8`, `100.64.0.0/10` [exclusivo `wg_internal_pinned`], `192.0.2.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255/32`, `::/128`, `::1/128`, `::/96`, `::ffff:0:0/96`, `::ffff:0:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `100::/64`, `2001::/32`, `2001:10::/28`, `2001:20::/28`, `2001:db8::/32`, `2002::/16`, `5f00::/16`), preservación TLS SNI/SAN, strip `Authorization` en redirects y **6 perfiles de allowlist aislados (`lan_ha`, `loopback_searxng`, `loopback_qdrant`, `wg_internal_pinned`, `corporate_intranet_allowlist`, `public_strict`)**. |
| **Push Privado** | Alertas Android | **100 % UnifiedPush + `ntfy` autoalojado** (`ntfy >= 2.38.4` server / `1.26.0` Android; `0 EUR/mes`: en WSL2 + Tailscale Free/LAN durante F1B-F2; en `prod-hub-linux` 24/7 desde F3; *flavors* `direct_mdm` y `play_store`, **0 `fcm_blind`**, payload `wake_id` opaco + `ts`/nonce sin prefijo `act_eph_`/`act_vlt_`) | Apache-2.0 *(dual Apache-2.0 / GPL-2.0; uso bajo Apache-2.0)* | Notificación ciega 0 PII y 0 fuga de clasificación `TERCEROS`; allowlist estricta de `push_endpoint_enc` al servidor propio; documenta con transparencia posibles retardos Doze/OEM en `play_store` (recomendando `direct_mdm` para L3 en tiempo real). |
| **Núcleo Backend** | Workspace Rust (15 crates: 9 core + 4 packs + 2 bins, 24 traits) | **Rust (`rust-toolchain.toml = 1.100.1`, MSRV `1.92`, `edition = "2024"`, `#![forbid(unsafe_code)]`, `[registry] global-min-publish-age = "7 days"` en Cargo 1.100+) + `tokio 1.54.2` + `tokio-rustls 0.26.6` / `rustls 0.23.49` (`default-features = false`, proveedor explícito `ring 0.17.14`, `0 aws-lc-sys`, `0 aws-lc-rs`) + `axum 0.8.9` + `reqwest 0.13.5` (`default-features = false`, `features = ["rustls-no-provider", ...]`, bloqueando el default `aws-lc-rs` de 0.13 e instalando `rustls::crypto::ring::default_provider().install_default()` al inicio) + `jiff` (tiempo/IANA TZ+DST en `SystemClock` y `RF-18`, sin `chrono` deprecado en `rusqlite 0.44.0`) + `tracing` (`RedactingJsonLayer` + `Redacted<T>` + `otel` opc. F4.0) + `pulldown-cmark 0.13.6` + `schemars 1.2` (JSON Schema `2020-12`) / `utoipa 6.0.0` + `symphonia 0.6.1` (`default-features = false`, `MPL-2.0` en `exceptions`: `symphonia-bundle-flac`, `symphonia-format-mkv`, etc.) + `rubato 0.16` + `c2pa` (`0.91.x`/`0.92.x`, `default-features = false, features = ["rust_native_crypto"]` en `nuka-infra-common` **compilada solo desde F4.0**, `0 reqwest`, `0 openssl`, sin `file_io`)** | MIT / Apache-2.0 / MPL-2.0 (`exceptions`) | Backend **100 % Linux LTS (`Ubuntu Server 26.04 LTS` / WSL2)** en Dev y Prod; 9 crates en `core/` (incluyendo `nuka-infra-common` [5 features ortogonales] y CLI unificada `nuka-server admin`) + 4 en `packs/` (SKU flags `sku-personal`/`sku-b2b-f40`/`sku-b2c-f4x` + toggle runtime) + 2 en `bins/`; **24 traits** en `nuka-ports`; test DAG hexagonal Fase 0 (`cargo metadata`); `0 reqwest` en `nuka-tts-worker` y `0 bip39`/`0 ort` en `nuka-gpu-gateway` validados por paquete `-p` en `cargo tree`; `nuka-server <= 192 MiB` RSS reposo (`0 bytes ort`). |
| **Seguridad Core** | Cripto y Auth (`nuka-infra-common` `crypto`/`ota`) | **RustCrypto (Edition 2024)** (`aes-gcm 0.11`, `p256 0.14`, `ed25519-dalek 3.0` [sin feature `std`, usado directamente para `PASETO v4.public` + `base64` sin `pasetors`/`orion`/`ed25519-compact`, 0 CVEs y 100 % determinista con `trait Clock`], `hmac`, `sha2`, `hkdf`, `ring::pbkdf2`, `zeroize`, `subtle` *constant-time*) + **`bip39 3.0`** (NFKD) + **`serde_json_canonicalizer 0.4.1`** + validación **X.509 offline** (`x509-parser`, Google Hardware Attestation Root CA + **ceremonia raíz TUF `2-de-3` YubiKeys + subclave delegada `crl_signer_ed25519`** + `android_crl_bundle.json` `max_age_days <= 30` / política air-gap `OWNER` `<= 180 d` + `nuka-server admin import-crl` / EK-AIK TPM 2.0) + `mlock` (`LimitMEMLOCK=64M`) | MIT / Apache-2.0 | `ES256` DER *low-S* hardware (incl. `REJECT`), JCS sin `float`, PoP/SAS *length-prefixed* (`nuka-sas-v1\0` incluyendo `spki_sha256_primary` + `server_ed25519_audit_pubkey`) con `server_confirm_otp` de 8 dígitos (TTL 120 s) fuera de banda, split `hardware_attestation_tier` + `crl_verification_status`, claves Ed25519 separadas (`paseto` vs `audit`), jerarquía HKDF unificada **`nuka-<dominio>-v1\0`** con **`app_aead_kek` desacoplada de `sqlcipher_key_epoch`**, **`sqlcipher_dek` determinista HKDF**, `vault_header.json` AAD de 4 épocas, blobs `STREAM` big-endian con **subclave HKDF única por `blob_id`**, `blind_index_key` con `LOOKUP_ONLY` + `expires_at`, verificación anti-truncamiento `NUKT` big-endian y esquemas canónicos completos de todos los payloads firmados. |
| **Persistencia y RAG** | BD Dual + Vector | **SQLCipher (`rusqlite >= 0.44.0` `bundled-sqlcipher-vendored-openssl` + `fts5`, SQLite `>= 3.55.0` / SQLCipher `>= 4.21.0` [`4.21.0` empaquetado en `rusqlite 0.44.0` -> `4.22.0` estable upstream]; evitar `5.0.0-rc.1` pre-GA; feature `ci-system-sqlite` exclusiva de `nuka-adapters-sqlcipher` solo para *fast-check* opcional sin sustituir SQLCipher real en GH Actions Linux `ubuntu:26.04` ni local; `PRAGMA user_version = 1`, `auto_vacuum = INCREMENTAL`, `temp_store = MEMORY`, `sqlite3_soft_heap_limit64(96 MiB)`) + `sqlite-vec 0.1.9` línea base estable (`INT8[768]` + `vec_int8()` + filtro `owner_user_id` vía `ScopedUserCtx`) + `FTS5` (`tokenize = 'unicode61 remove_diacritics 2'`, `secure-delete=1`)** (`nuka_vault.db` **21 tablas** `synchronous = FULL` + `nuka_ephemeral.db` **6 tablas** `synchronous = NORMAL`) *(F4.0 B2B: single-tenant on-premise por PYME, conservando `tenant_id` en DDL; `Qdrant >= 1.20.4 + LUKS` `Should`)* | BSD / MIT / Apache-2.0 | Parchea `CVE-2026-119374`; 0 FK cruzadas; `PRIMARY KEY (tenant_id, epoch_id)` en `audit_epoch_seals` con sentinela entero `0`; `trg_users_keep_last_owner_*`; `trg_rag_chunks_no_update` upgrade monotónico; `pairing_state` en `devices`; `expires_at` (`CHECK > created_at`) en `LOOKUP_ONLY`; `trg_documents_no_classification_downgrade`; metadatos de citación en `rag_chunks_meta`; `editable_fields_json '{}'`; `inquiry_response_*` (sin `'PROVIDE_DATA'` en `decision`); `CHECK` estado<->decisión y `cloud_byo`; lease `EXECUTING_L3` (`120 s`) + `UNKNOWN_EXTERNAL_OUTCOME` + `'RECONCILED_NOT_EXECUTED'`; `'DEAD_LETTER'` en las 3 colas async; `meeting_consent_records` opt-in sin `CASCADE` (3 años LOPDGDD Art. 78); **`rekey` crash-safe copy-to-temp + sonda arranque `{epoch, epoch+1}`**; caché `70,3 MiB <= 72 MiB`; `tombstones_ledger.enc` anti-truncamiento; backups `restic >= 0.20.0` (`14 d` personal / `30 d` B2B). |
| **Inferencia LLM + Visión** | Runtime Multi-HW | **`llama-server` Router Mode (commit `llama.cpp` fijado en `models.lock.json`, `--models-max 1 --api-key-file <ruta_acl>`, `cache-ram = 0`, `slots = true`, `jinja = true` con `--chat-template-file` auditado, `reasoning-format = deepseek`, `reasoning-budget = 1024`, `parallel = 1` en dev / `-np 4` en B2B, `ctx-size = 4096` / `-c 8192` `q4_0`/`q8_0` priorizado en Spike Día 1 si `<= 5,2 GB`, `flash-attn = on`)** con **4 ficheros de presets separados**: **`config/llama_presets.ini`** (1 único preset residente `[qwen3.5-4b]` `Q4_K_M` + `[gemma4-e4b-alt]` + Hub CPU), **`config/llama_presets_moe.ini`** (`Gemma 4 26B-A4B` excluyente 32 GB), **`config/llama_presets_b2b.ini`** (`b2b-gpu-16g` / `b2b-gpu-24g` F4.0) y **`evals/llama_presets_redteam.ini`** (juez `:8082`); **`ContextBudget` determinista completo**; VLM aislado (`tools=[]`, `RAG=0`, `--image-max-tokens 768`/`1024`); `prompts/` versionados SHA-256; `tier:cloud_byo` F2 *Should* default OFF (`daily_spend_cap_eur = 0.00`, `daily_token_cap = 0`, allowlist por defecto 100 % UE soberana: `Scaleway Paris` ZDR + `Mistral AI EU` `api.eu.mistral.ai` con `zdr_contract_attested = true`; Azure solo `enterprise_custom_opt_in` B2B) | MIT / Apache-2.0 | 0 recargas ocultas VRAM (1 solo preset en dev); multi-slot aislado en B2B; borrado KV *fail-closed* `POST /slots/{i}?action=erase` verificando contrato exacto Router Mode en Spike Día 1; SHA-256 en runtime; CUDA (3060 Ti vía WSL2 `/dev/dxg`) y Vulkan `-ub 512` (780M nativo Windows 11 `24H2+` vía WSL2 `mirrored` con `icacls` NTFS); VLM `tools = []` anti-IPI visual. |
| **Pipeline Voz (Subprocesos Aislados)** | STT + VAD + Wake-Word + `bins/nuka-tts-worker` | Subproceso externo **`whisper.cpp`**: **`whisper-small` (`MIT`) en CPU como estándar interactivo PTT** (ES/EN + filtro anti-alucinaciones en silencio; ruta futura: `Moonshine` MIT streaming CPU; **también vía `POST /internal/v1/stt/transcribe` en `nuka-gpu-gateway :8444`**) y **`whisper-large-v3-turbo` (`MIT`) reservado a reuniones batch (F2)** (**estrictamente en CPU en 8 GB personal F2/F3; GPU solo en `prod-worker-gpu >= 16-24 GB` B2B**) + **`Silero VAD` (`MIT`)** + **`microWakeWord` (`Apache-2.0`, nativo ESPHome/F3)** + **`rubato 0.16`** (`MIT/Apache-2.0`) + **`bins/nuka-tts-worker`** (único enlace `ort = { version = "=2.0.0-rc.15", default-features = false, features = ["std", "ndarray", "load-dynamic"] }` -> `2.0.0` GA pre-F4.0 [bloqueando `download-binaries`/`fetch-models`/`tls-native`, cargando `libonnxruntime.so` local verificado por SHA-256; Plan B worker Python `onnxruntime` tras `TtsProvider` UDS], `feature = "c2pa"` `rust_native_crypto` **activada en F4.0** sin `file_io`, `0 reqwest`, *idle TTL* `5 min`): ES/EN **`kokoro-v1.0.onnx` + `voices-v1.0.bin`** (`CMUdict` `BSD-2-Clause` + fallback OOV + G2P ES propio); extensibilidad **`LanguagePack` ISO 639-1** + **`Meta AudioSeal` MIT ONNX opset 17 (`T % 320 == 0` 24->16->24 kHz `rubato`, estado continuo *overlap-add*, `<= 80 ms`/`<= 120 MiB`) + `c2pa` en memoria + `JSON-LD` texto (F4.0)** | MIT / Apache-2.0 / BSD / CC0 | Cumplimiento físico real de latencia PTT en CPU 8C; wake-word F3 100 % limpio (`microWakeWord`, 0 `openWakeWord` CC BY-NC-SA); 0 % GPL/NC/SA/CC-BY; `verify_models_lock.py` SHA-256 + magic-header para GGML `.bin` y `voices-v1.0.bin`; 0 bytes `ort` en `nuka-server`/`nuka-adapters-ai`/`nuka-gpu-gateway`; 0 `reqwest` en `nuka-tts-worker`; doble capa Art. 50(2) en F4.0. |
| **RAG / NER / Docs / Diarización** | 3 Workers Python (`Python 3.14.11` / fallback `3.13.18` vía `uv 0.14.0`, Aislamiento SO Linux sin Red) | **`Python 3.14.11` (default Ubuntu 26.04 LTS; fallback por `.venv` a `Python 3.13.18` vía `uv 0.14.0` si algún paquete carece de wheel `cp314`; prohibido `Python 3.15` hasta existir wheels `onnxruntime` estables) + `.venv` + `pyproject.toml` + `uv.lock` + `uv sync --locked --no-dev`** (hashes SHA-256 multiplataforma, `syft`/`uv export --format cyclonedx1.5`, `uv audit`, `onnxruntime 1.32.x`). **`rag_ner_worker_py`** (CPU ONNX, *lazy-load*, pico **`~2,4-4,1 GB`**): `Qwen3-Embedding-0.6B` ONNX INT8 (MRL `768d` + renorm L2 + `vec_int8()`), `BAAI/bge-reranker-v2-m3` ONNX INT8 (RRF `k = 60`, `top_30` vec + `top_30` FTS5 -> `top_16` -> Confidence Gating -> reranker), F2 **`fastino/gliner2-privacy-filter-PII-multi` (ES/EN, exportado a ONNX offline fuera del runtime y ejecutado con `onnxruntime` puro, `0 torch`)**; **`doc_ingest_worker_py`** (solo `dev-*` y `prod-worker-gpu`, **0 en `prod-hub-linux`**, `max_tasks_per_child = 1` B2B): **`docling-slim`** (`MIT`, extras CPU `convert-core`/`format-pdf`/`feat-ocr-rapidocr-onnx` verificando `0 torch` y evitando `models-onnxruntime` GPU si arrastra `onnxruntime-gpu`/`torch`, + fallback formal `pypdfium2`/`docling-parse`/`RapidOCR`) + `charset-normalizer` + normalización imagen VLM; **`media_batch_worker_py`** (efímero `stdio`/pipe, **desactivado por defecto `tenants.diarization_enabled = 0` hasta EIPD Art. 9 con fallback permanente sin biometría; en B2B delegado a `prod-worker-gpu :8444` con flag `diarize` y fallback CPU en Hub**): `sherpa-onnx` (`cp313`/`cp314`) + `pyannote-segmentation-3.0` ONNX (`MIT`) + `3dspeaker_speech_eres2net` ONNX (`Apache-2.0`) | MIT / Apache-2.0 / BSD / MPL-2.0 *(lista blanca nominal `certifi`, `tqdm`, `pathspec` en `NOTICE`)* | Reproducibilidad determinista con `uv.lock`; prohíbe `PyTorch`, `torchcodec`, `chardet`, `soundfile`/`libsndfile` (LGPL-2.1), `PyMuPDF`, `EasyOCR`, FFmpeg GPL (`libav*`/`libswresample`), `.h5`/`.hdf5`/`.keras`/`.dill`/`.cloudpickle`/`.mar` y pesos pickle/PyTorch (escáner `pickletools.genops()` 0-5 + `.npy`/`.npz` numéricos sin `dtype=object` + magia ZIP); SHA-256 `models.lock.json`; token IPC por archivo ACL/pipe/`stdin` (`0 env`); sin red a nivel de kernel Linux (`bwrap`+AppArmor `/etc/apparmor.d/bwrap-userns-restrict`+`seccomp`+cgroup v2 `Delegate=yes`) desde F1B. |
| **Bus Herramientas y Auxiliares** | 4 Crates `packs/` + MCP Dual (`ADR-010`) + Contenedores BYO Externos | **4 Crates Proxies/Brokers Rust en `packs/`** (red vía `nuka-infra-common::SafeHttpClient` y `l3_broker_credentials`; **100 % BYO-OAuth**, **Jira Cloud REST API v3**) + **MCP Dual (`rmcp >= 3.15.0` + `schemars 1.2`):** **Clase A `stdio_sandboxed`** (local en `bin/mcp/`, 0 sockets, Linux `bwrap`+AppArmor `/etc/apparmor.d/bwrap-userns-restrict`+`seccomp`+cgroup v2 desde F1B, JCS triple pinning) + **Clase B `streamable_http_broker`** (futuros MCP internos/terceros F2/F4.0 mediados por Rust `SafeHttpClient` + OAuth 2.1 PKCE S256 + RFC 9728/8414/8707 + `l3_broker_credentials` + JCS capability pinning + `is_tainted = 1` + Barrera 1). **Auxiliares externos opcionales (NO empaquetados, fuera del SBOM comercial):** **`SearXNG` (`AGPL-3.0` + `Valkey >= 9.2.2` `BSD-3` en `127.0.0.1:8888`)**, Home Assistant (`Apache-2.0`, F3), Wyoming (`MIT`) + `microWakeWord` (`Apache-2.0`, ESP32-S3 F3), `Qdrant >= 1.20.4` (`Apache-2.0`, F4.0 `Should`, `loopback_qdrant`) | Apache-2.0 *(SearXNG `AGPL-3.0` + Valkey `BSD-3` externos BYO, 0 distribución ni enlace)* | Bloquea SSRF y red en kernel Linux sin Admin desde F1B; elimina complejidad de `AppContainer`/Named Pipe en servidor; triple pinning SHA-256 sobre JCS RFC 8785 anti-TOCTOU y *rug-pull*; *namespacing* `<pack_id>.<tool_name>`; 0 IMAP crudo; aislamiento legal absoluto frente a `AGPL-3.0`. |
| **Cliente Nativo** | App + Mascota 0 EUR | **Flutter `3.50.4` (Dart `3.14.4`) + `flutter_riverpod 3.5.x` (Riverpod 3.x: `Notifier`/`AsyncNotifier`, `Ref` unificado) + `.arb` l10n (ES/EN + `LanguagePack`) + base visual `design/` v3.0/`v5.4.0` (`assets/branding_v3/tokens.json`, `nuka_tokens.dart` en paridad 1:1, `ui_icons/`, fuentes OFL locales `Plus Jakarta Sans` + `JetBrains Mono`, modo claro `#F3EEE7` por defecto, 0 emojis, 0 `U+2014`/`U+2013`, 4 pestañas) + `CustomPainter`/`AnimationController` nativo (`NukaMascotPainter` 0 EUR, `reducedMotion` poses estáticas + throttle background + 60/120 Hz, ref. `assets/branding_v3/nuka_mascot_*`) + AST Markdown endurecido + botón reporte IA + canales `AndroidKeyStore`/CNG-TPM 2.0 (`ES256` DER *low-S* + X.509 attestation) + `Silero VAD` FFI (16 KB) + caché offline cifrada / `FLAG_SECURE` / `allowBackup="false"` / bloqueo biométrico-PIN / purga al revocar** | BSD / MIT *(activos visuales y mascota: Todos los derechos reservados)* | Android 11+ producto mín. (dev físico **Android 12+**, *flavors* `direct_mdm` y `play_store`) y **Windows 11 `24H2+` nativo = cliente escritorio Flutter únicamente** (CNG/TPM 2.0 `ES256`, **`Win32 Authenticode` F4.0**, MSIX opc.; sin iOS/macOS F0-F4.0, enums DDL listos para expansión futura), **0 EUR perpetuo, 0 marca de agua, 0 `.so` EGL, WCAG 2.1 AA (*Should* B2B F4.0; obligatorio legal EAA en F4.x B2C)**. |

---

# 3. Núcleo Orquestador, Router y Gestor de VRAM/RAM

## 3.1 Algoritmo de Enrutamiento en Cascada (Sin *Mode-Drift* ni Swaps, con Auto-Escalado Local y Nivel 3 BYO-API Opcional)

1. **Nivel 0 - Vía Determinista (`< 50 ms`, 0 GPU):** Gramática rápida, comandos registrados, detección estricta del Easter egg exacto `"Hola, Shiny"` / `"Hola Shiny"` en PTT, atajos de agenda y entidades Home Assistant (Fase 3) sin invocar al LLM.
2. **Nivel 1 - Clasificador Rápido sobre Modelo Residente (`<= 500 ms p95` en `dev-win-rtx3060ti` [calibrado empíricamente `409,59 ms p95` con `erase_slot` + `cache_prompt: false`], `<= 1.200 ms p95` en `dev-laptop-8845hs`, `<= 3.500 ms p95` en Hub CPU; 0 Swaps VRAM):** Llamada estructurada JSON Schema ejecutada sobre el **mismo modelo residente `Qwen3.5-4B`** (0 recargas VRAM, aprovechando `cache_prompt: true` sobre el prefijo del sistema dentro del mismo ámbito usuario/taint) con **`--jinja` activo en `llama-server`** (plantilla verificada/fijada por SHA-256 o `--chat-template-file` auditado) y parámetro JSON por petición **`chat_template_kwargs: { "enable_thinking": false }`** (nunca flags de arranque CLI contradictorios ni texto inline `/no_think`), determinando idioma (**`LanguageCode` ISO 639-1, p. ej. `'es'`/`'en'` o `'und'`**), intención, necesidad de RAG, herramientas candidatas y complejidad (`>= 95 %` precisión en `>= 150` casos golden ES/EN).
3. **Nivel 2 - Despacho al Especialista Óptimo y Auto-Escalado Local (0 EUR):**
   - `FAST_CHAT`: **`Qwen3.5-4B`** (`chat_template_kwargs: { "enable_thinking": false }`, streaming, `-c 4096` suelo; eval opcional `-c 8192` en Spike Día 1).
   - **Auto-escalado local automático ante fallo o baja confianza:** si una ejecución `FAST_CHAT` o una llamada *tool-calling* / *Structured Outputs* JSON falla la validación de esquema JSON o devuelve señal explícita de baja confianza (`confidence < 0,70`) tras **1 reintento** local, el orquestador escala automáticamente en local (0 swaps VRAM) a **`DEEP_REASONING` (`chat_template_kwargs: { "enable_thinking": true }` aprovechando el techo `reasoning-budget = 1024` configurado en el preset `[qwen3.5-4b]`)** (o al tier MoE `Gemma 4 26B-A4B` si el sistema opera en modo dedicado), respetando en todo momento las cuotas `max_tool_steps <= 6`, los timeouts y el semáforo GPU.
   - `DEEP_REASONING`: **`Qwen3.5-4B` en el mismo preset residente `[qwen3.5-4b]`** activando **`chat_template_kwargs: { "enable_thinking": true }`** por petición API bajo el límite **`reasoning-budget = 1024`** del preset (**0 ms reales de recarga VRAM**, `reasoning-format = deepseek`, verificando en Spike Día 1 cualquier campo nativo por petición de la compilación fijada de `llama.cpp`; **el parser de respuesta elimina obligatoriamente `<think>...</think>` antes de persistir en BD o enviar a la UI**, y el bloque de razonamiento de un turno `is_tainted = 1` jamás se persiste en Memoria Capa 2 ni se reutiliza fuera del turno), escalando en modo dedicado excluyente (cerrando IDE/WSL2/Docker y descargando workers pesados) a **`Gemma 4 26B-A4B` MoE** en 32 GB RAM (en modo dedicado MoE, el clasificador Nivel 1 corre sobre el propio MoE cargado evitando swaps bajo `--models-max 1`).
   - `TOOL_AGENT`: Ciclo controlado MCP Dual (`ADR-010`, `rmcp >= 3.15.0`: Clase A `stdio_sandboxed` local sin red y Clase B `streamable_http_broker` futuro mediado por Rust `SafeHttpClient`) evaluando L0-L3 y estado `TAINTED` monotónico en cada invocación individual, aplicando cuotas **`max_tool_steps <= 6`**, timeouts por herramienta, cuotas L1/L2/min y *kill-switch* (`ASI08`/`ASI10`), y pasando `search.query` por el scrubber PII Rust (bloqueado en L0/L1 si `TAINTED`, solo elevable a L3 firmado).
   - **Presupuesto Determinista de Contexto (`ContextBudget`), Plantillas Versionadas `prompts/` y Compactación (`> 75 %`):**
     - **Plantillas `prompts/` versionadas (SHA-256 en `models.lock.json`):** el prompt de sistema, las instrucciones de router y los bloques de citación se cargan desde archivos versionados verificados por SHA-256. Los hechos de Memoria Capa 2 se encapsulan explícitamente en **`<verified_user_facts>...</verified_user_facts>`** (aislados de `<untrusted_data_*>` y solo inyectados en turnos `is_tainted = 0`).
     - **En `-c 4096` (suelo seguro 8 GB VRAM):** `system+tools <= 650 tok`, `RAG <= 1.024 tok` (`top_k_inject <= 4 x 256 tok`), `history <= 1.100 tok`, `query <= 384 tok`, `output/reasoning <= 938 tok` (total `<= 4.096 tok`). **Turno VLM aislado:** `tools = []`, `RAG = 0`, `--image-max-tokens 768`, `history <= 512 tok`.
     - **En `-c 8192` (`Q4_K_M` + KV `q4_0`/`q8_0`, priorizado en Spike Día 1 si `<= 5,2 GB` VRAM):** **`system+tools <= 900 tok`, `RAG <= 2.048 tok` (`top_k_inject <= 8 x 256 tok`), `history <= 2.800 tok`, `query <= 512 tok`, `output/reasoning <= 1.932 tok`** (total `<= 8.192 tok`) y **VLM `--image-max-tokens 1024`**.
     - **Compactación determinista (`> 75 %`):** cuando el contexto acumulado supera el `75 %` de la ventana activa (en turnos `is_tainted = 0`), el orquestador compacta los turnos más antiguos en `compacted_summary_enc` (en `CONFIDENTIAL` y `TERCEROS` la compactación queda congelada por Barrera 2).
   - **Pipeline RAG Híbrido con RRF (`k = 60`) y Citas Verificables:** *chunking* determinista **`<= 256 tok/chunk` (objetivo `192-256 tok` con `15 %` de solapamiento)** respetando encabezados y tablas (*heading/table-aware*, guardando `page_number`, `section_path_enc`, `char_start`, `char_end` y `embedding_model_version`); recuperación híbrida **`top_30` vectorial (`vec_int8` cosine) + `top_30` `FTS5` -> fusión Reciprocal Rank Fusion (`k = 60`) -> `top_16` -> Confidence Gating -> `bge-reranker-v2-m3` ONNX INT8** -> inyección acotada por `ContextBudget` (`top_k_inject <= 4` en `-c 4096` / `<= 8` en `-c 8192`) con formato obligatorio de cita **`[Doc · p.X · §Y]`**.
   - Colas asíncronas separadas con lease/retry/idempotencia sin lavado de `TAINTED` (transicionando a estado terminal `'DEAD_LETTER'` tras agotar `max_attempts = 3`): `PROACTIVE_CRON` / `OFFLINE_OUTBOX` / `VISION_OCR_OWN` en `async_jobs_and_outbox` (`vault`, `is_tainted = 0`); `CONFIDENTIAL_DEFERRED` / `VISION_OCR_CONFIDENTIAL` en **`vault_confidential_jobs`** (`vault`, `CONFIDENTIAL`, `is_tainted = 1`); `MEETING_BATCH` / `VISION_OCR_TERCEROS` / `TAINTED_DEFERRED` en `ephem_async_jobs` (`ephemeral`, 100 % `TERCEROS`), arbitrados por el semáforo GPU y el árbitro de RAM CPU.
4. **Nivel 3 Opcional (*Should*, Diferido a Fase 2) - Escalado a API LLM Externa (`tier:cloud_byo` en `LlmProvider`, Desactivado por Defecto):**
   - Adaptador opcional en `nuka-adapters-ai` (**prioridad *Should (S)*, diferido a Fase 2 junto con NER `>= 92 %`, desactivado por defecto con techos duros `daily_spend_cap_eur = 0.00` y `daily_token_cap = 0`**, sugiriendo en UI un tope responsable de `5,00 EUR/mes` tras activar -> 0 EUR/mes por defecto). Se sugiere **únicamente** cuando la consulta desborda la ventana local (`-c 4096`, o `-c 8192` si se valida en Spike Día 1) o falla/devuelve baja confianza tras el auto-escalado local (`enable_thinking: true`). Restringido por defecto exclusivamente a **proveedores 100 % soberanos UE con API OpenAI-compatible y ZDR verificable**: **`scaleway_paris`** (`https://api.scaleway.ai/...`, ZDR nativo por defecto) y **`mistral_eu_zdr`** (host fijado estrictamente a `api.eu.mistral.ai`, exigiendo confirmación firmada `zdr_contract_attested = true` en configuración del tenant y bloqueando modelos `preview` y el host global `api.mistral.ai`). `Azure OpenAI EU Data Zone` queda retirado de la allowlist por defecto y relegado a un perfil **`enterprise_custom_opt_in`** desactivado por defecto en F4.0 B2B con aviso expreso de jurisdicción matriz EE. UU. (CLOUD Act) firmado por `OWNER`.
   - **Barreras duras en Rust y SQL (fuera del LLM):** (a) **elegibilidad exclusiva `PERSONAL`/`INTERNAL` con `is_tainted = 0`, `risk_level = 'L3'` y `detected_language IN ('es','en')`** impuesta tanto en Rust como mediante **`CHECK (tool_name != 'llm.escalate_cloud_byo' OR (risk_level = 'L3' AND is_tainted = 0 AND data_classification IN ('PERSONAL','INTERNAL') AND detected_language IN ('es','en')))`** en `action_message_queue` (acotación intencional a ES/EN en F0-F4.0, migrable a tabla `verified_language_packs` en F4.x; prohibición total en `ephem_action_message_queue`); (b) paso obligatorio por el **Scrubber PII determinista Rust + NER F2 (`GLiNER2` ONNX multi-grafo para ES/EN; cualquier idioma adicional solo vía `LanguagePack` habilitado con `pii_ner_verified = true` en `F1 >= 92 %` del benchmark golden). En modo *best-effort* (`lang` fuera de `enabled_languages`, `pii_ner_verified = false` o `'und'`), `tier:cloud_byo` queda automáticamente bloqueado en *fail-closed***; (c) **0 % ejecución autónoma (L0/L1)**: genera tarjeta L3 (`llm.escalate_cloud_byo`, TTL corto `<= 15 min`) en `action_message_queue` con **resumen visible + visor desplegable del prompt redactado completo** en `canonical_args` (`original_canonical_args_sha256`), dominio destino `target_ascii_punycode` y aprobación humana firmada **`ES256` DER *low-S*** sobre JCS sin `float`; y (d) ejecución exclusiva desde el Broker L3 vía **`nuka-infra-common::SafeHttpClient` (`public_strict`)** con credenciales aisladas en `l3_broker_credentials`. En Fase 4.0 B2B requiere habilitación explícita por `OWNER`, DPA Art. 28 con el proveedor elegido y declaración en la ficha ET Art. 64.4.d.

## 3.2 Orquestación de VRAM/RAM, 4 Presets Separados (`llama_presets*.ini`) y Hardware Real

`nuka-application` verifica los digests SHA-256 en **`models.lock.json`** para **todos los binarios, modelos, proyectores (`mmproj-Q8_0`), plantillas `prompts/`, plantillas Jinja GGUF auditadas y JSONs de tokenizador** (`llama-server`, `whisper.cpp`, `nuka-tts-worker` y los **3 workers Python**) antes de cargar pesos, y controla **`llama-server` en Router Mode** (commit fijado en `models.lock.json`) mediante **`--models-preset <archivo_ini> --models-max 1 --api-key-file <ruta_acl>`** (token CSPRNG efímero en archivo con permisos `0600` en Linux LTS/WSL2 o `icacls <ruta> /inheritance:r /grant:r "%USERNAME%:(R)"` en Windows 11 `8845HS` Vulkan, nunca `--api-key` en `argv`/`env`). Los presets se separan en **4 archivos dedicados** evitando mezclar perfiles incompatibles:

- **`config/llama_presets.ini` (presets de servicio estándar dev 8 GB y Hub; 1 único preset residente):** directivas comunes `cache-ram = 0`, `slots = true`, `jinja = true` con `--chat-template-file` auditado (o SHA-256 verificado de la plantilla GGUF), `reasoning-format = deepseek`, `reasoning-budget = 1024`, `parallel = 1`, `ctx-size = 4096` (suelo obligatorio; **`-c 8192` con KV `q4_0`/`q8_0` priorizado en Spike Día 1 solo si `<= 5,2 GB` VRAM**), `flash-attn = on`, `cache-type-k = q8_0`, `cache-type-v = q8_0`:
  - **`[qwen3.5-4b]` (único preset residente para FAST_CHAT, Router N1, Visión y DEEP_REASONING):** modelo principal **`Q4_K_M`** (defecto seguro en 8 GB VRAM; `Q5_K_M` opcional Spike Día 1 solo si `<= 5,2 GB` con Flutter + navegador) + `mmproj-Q8_0`, **`image-max-tokens = 768` en `-c 4096` (`1024` en `-c 8192`)**. El razonamiento profundo se alterna dinámicamente por petición API mediante **`chat_template_kwargs: { "enable_thinking": true | false }`** bajo el tope **`reasoning-budget = 1024`** fijado en el preset (eliminando `<think>...</think>` antes de persistencia/UI) **sin declarar un segundo preset**, evitando cualquier descarga/recarga oculta bajo `--models-max 1`.
  - **`[gemma4-e4b-alt]`:** alternativa `Apache-2.0` pura atención en `IQ4_XS` (~4,76 GB archivo; ~8B totales con capas PLE) con **offload CPU explícito de capas PLE vía regex `-ot`** medido y fijado en Spike Día 1 (`<= 5,2 GB` VRAM). **Actúa como conmutación automática del gate bloqueante Spike Día 1 si el estado recurrente SSM de `Qwen3.5-4B` no queda completamente a cero tras `action=erase`.**
  - **`[qwen3.5-2b-hub-cpu]`:** fallback CPU primario del Hub `prod-hub-linux` (`-ngl 0`, **`~2,2 GB` RAM *lazy***; alternativa documentada: `[gemma4-e2b-hub-cpu]`, `Gemma 4 E2B` `Q4_K_M`).
- **`config/llama_presets_moe.ini` (perfil dedicado excluyente 32 GB dev):**
  - **`[gemma4-26b-a4b-moe]`:** único MoE recomendado para 32 GB RAM (`IQ4_XS` ~13,5 GB / `Q4_K_M` ~16,5 GB disco, `~18,5-22 GB` proceso `llama-server` / `~21,8-29,3 GB` total sistema, `-ot ".ffn_.*_exps.=CPU"`, ejecutado **únicamente en perfil excluyente** cerrando IDE/WSL2/Docker y workers pesados; **el Spike Día 1 verifica que las capas no-experto y tensores compartidos/PLE quepan en `<= 5,5-6,2 GB` VRAM en RTX 3060 Ti**).
- **`config/llama_presets_b2b.ini` (perfiles multi-slot F4.0 B2B en `prod-worker-gpu`, 3-8 usuarios concurrentes):**
  - **`[b2b-gpu-16g]` (16 GB VRAM, 3-6 concurrentes):** `Qwen3.5-4B Q4_K_M` (o `Gemma 4 E4B`), `parallel = 4` (`-np 4`), `ctx-size = 16384` total (`4096`/slot, KV `q8_0`), `~7,5-9,5 GB` VRAM dejando holgura segura para `mmproj-Q8_0` y `whisper-large-v3-turbo` GPU arbitrados por semáforo.
  - **`[b2b-gpu-24g-throughput]` (24 GB VRAM, 5-8 concurrentes):** `Qwen3.5-9B Q4_K_M` (`Apache-2.0`), `parallel = 4` (`-np 4`), `ctx-size = 16384` total (`4096`/slot, KV `q8_0`), `~10-12 GB` VRAM.
  - **`[b2b-gpu-24g-moe]` (24 GB VRAM, razonamiento avanzado):** `Gemma 4 26B-A4B Q4` (`Apache-2.0`), `parallel = 2` (`-np 2`), `ctx-size = 16384` total (`8192`/slot), `~18-20 GB` VRAM con STT batch diferido a cola sin solape. En todos los perfiles B2B multi-slot es obligatorio **`POST /slots/{i}?action=erase` *fail-closed*** por slot y **`cache_prompt = false` inter-usuario**.
- **`evals/llama_presets_redteam.ini` (jueces Red-Team cross-family `:8082`, `-ngl 0`, solo Puerta 5):** `[gemma4-e4b-judge-cpu]` (juez principal cuando el objetivo es familia Qwen), `[qwen3.5-4b-judge-cpu]` (juez principal cuando el objetivo es familia Gemma) y presets extensibles declarados en `evals/redteam_models.yaml` (imponiendo en script `target_family != judge_family`).

El **semáforo GPU** en Rust coordina descargas explícitas (`/models/unload`) cuando se cede GPU a tareas batch, STT GPU (solo B2B `>= 16-24 GB`) o MoE, y el **árbitro de RAM CPU** controla la descarga por inactividad y **perfiles excluyentes** tanto en `prod-hub-linux` como en desarrollo `dev-*`:

- **Preset `dev-win-rtx3060ti` (Ryzen 7 5800X + 32 GB DDR4 + RTX 3060 Ti + TPM 2.0 + `>= 80-100 GB` NVMe libres; backend 100 % en WSL2 `Ubuntu 26.04 LTS` + cliente Flutter nativo Windows 11 `24H2+`):**
  - *GPU (CUDA vía passthrough `/dev/dxg` en WSL2 Ubuntu 26.04 LTS):* `llama-server --models-preset config/llama_presets.ini --models-max 1 --api-key-file <ruta_acl>`. El preset único **`[qwen3.5-4b]`** fija `parallel = 1` (`-np 1`) y `ctx-size = 4096` junto a `mmproj-Q8_0` (**~3,8-4,95 GB VRAM pico en `Q4_K_M`** incluyendo visión `768 tok`). En el mismo ámbito, `nuka-adapters-ai` envía `cache_prompt: true` con `id_slot` explícito; **ante cualquier cambio de `tenant_id`, `owner_user_id`, transición `is_tainted = 0 <-> 1` o *Fork Clean Context*, impone aislamiento estricto *fail-closed* de caché KV (`cache-ram = 0` + `POST /slots/{i}?action=erase` verificando HTTP 200 + `cache_prompt: false` en el turno de transición)**. **Gate bloqueante Spike Día 1 (Fase 0):** (1) verificar el contrato HTTP exacto de `action=erase` en Router Mode (query `?model=<id>` frente a JSON body `{"model": ...}` o puerto backend directo) y el parámetro nativo de `reasoning-budget`; (2) ejecutar **test canario empírico confirmando que el estado recurrente Gated DeltaNet / SSM (`llama_memory_recurrent` / `gated_delta_net.cu`) queda completamente puesto a cero** tras `action=erase`, con **switch automático a `Gemma 4 E4B` (`IQ4_XS` + `-ot` PLE CPU, pura atención)** si persiste fuga; (3) **priorizar `-c 8192` (`Q4_K_M` + KV `q4_0`/`q8_0`)** solo si cabe holgadamente dentro de `<= 5,2 GB` VRAM con Flutter + navegador (suelo `-c 4096`, `Q5_K_M` opcional); y (4) confirmar que las capas no-experto de `Gemma 4 26B-A4B` caben en `<= 5,5-6,2 GB` VRAM en RTX 3060 Ti.
  - *RAM/CPU (8C / 32 GB DDR4) y Disciplina de Perfiles Excluyentes:*
    - **Modo normal con disciplina *lazy-load*:** `rag_ner_worker_py` (**`~2,4-4,1 GB`** pico con todos los modelos ONNX cargados: `Qwen3-Embedding-0.6B` `~1,0-1,5 GB`, `bge-reranker-v2-m3` `~0,9-1,4 GB`, `GLiNER2` multi-grafo ES/EN `~0,5-1,2 GB`), `doc_ingest_worker_py` (`~1,5-3,5 GB` bajo demanda), `whisper.cpp` `whisper-small` CPU (`~0,5-0,9 GB`; `whisper-large-v3-turbo` `q5_0` batch F2 **estrictamente CPU** `~1,4-2,0 GB` RAM en exclusividad con OCR), `bins/nuka-tts-worker` (`~0,6-1,2 GB`), `media_batch_worker_py` efímero (`~0,5-1,5 GB`) y `nuka-server` (**`<= 192 MiB` RSS reposo**). Total sin IDE/WSL2 extra/Docker: `~11,5-19,3 GB`. **Con IDE + WSL2 + Docker (`~6-12 GB`), el árbitro de RAM en `dev-*` impone *lazy-load* y exclusividad entre `doc_ingest_worker_py`, `whisper-large-v3-turbo` y los modelos NER/reuniones.**
    - *Modo excluyente Red-Teaming 3-Puertos (`:8080/:8081/:8082`, Puerta 5):* `:8080` (`Qwen3.5-4B` GPU + ~1,5 GB RAM host) + `:8081` (`nuka-server` eval-harness) + `:8082` (`evals/llama_presets_redteam.ini`: `gemma4-e4b-judge-cpu` ~5,5-6,5 GB RAM CPU) + `rag_ner_worker_py` (~2,4-4,1 GB) + Promptfoo/Garak (~1,5-2,5 GB) + SO/WSL2 (~5-7 GB) = **`~16-22 GB` RAM** -> **exige cerrar IDE y contenedores innecesarios** para garantizar 0 paging en 32 GB.
    - *Modo excluyente MoE (`config/llama_presets_moe.ini`):* **`Gemma 4 26B-A4B`** (`~18,5-22 GB` RAM proceso `llama-server` / `~21,8-29,3 GB` total sistema, viable en 32 GB) **únicamente cerrando IDE/contenedores extra y descargando `rag_ner_worker_py`, `doc_ingest_worker_py` y `nuka-tts-worker`** (`6-10 tok/s`, nunca simultáneo con Red-Teaming 3-puertos).
- **Preset `dev-laptop-8845hs` (Ryzen 7 8845HS + 32 GB DDR5 unificada + Radeon 780M + `>= 80 GB` NVMe libres; WSL2 `Ubuntu 26.04 LTS` + `llama-server` Vulkan nativo Windows 11 `24H2+`):**
  - *iGPU Vulkan:* el backend `nuka-server` corre en **WSL2 `Ubuntu 26.04 LTS`** y conecta con `llama-server` Vulkan nativo en Windows 11 `24H2+` en **`127.0.0.1:8080` vía WSL2 `networkingMode=mirrored` + `--api-key-file`** (protegido en NTFS mediante **`icacls <ruta> /inheritance:r /grant:r "%USERNAME%:(R)"`**; `--models-preset config/llama_presets.ini --models-max 1`, `ubatch-size = 512` anti-TDR, UMA/GTT verificada en BIOS, `~14-25 tok/s`, Router N1 `<= 1.200 ms p95`). *(Nota: MoE 26B y Red-Team 3-puertos NO están garantizados ni recomendados en portátil por competencia con los 32 GB unificados.)*
  - *CPU/RAM (disciplina estricta en 32 GB unificados):* con todos los workers cargados + iGPU (`~15,1-23,8 GB` sin IDE), sumar IDE/navegador (`6-12 GB`) superaría los 32 GB (`21,1-35,8 GB`). Por ello, `dev-laptop-8845hs` impone **lazy-load agresivo (máximo 1 worker pesado simultáneo)** manteniendo el pico real con IDE abierto por debajo de **`26 GB`** (`nuka-server`, SQLCipher dual `70,3 MiB`, `whisper-small` CPU Zen 4 AVX-512 y `bins/nuka-tts-worker` bajo demanda).
- **Preset `prod-hybrid` (Fase 3+: `prod-hub-linux` mínimo Ryzen `>= 6C/12T` Zen 3+, `>= 32 GB RAM` + TPM 2.0 + `prod-worker-gpu` en `Ubuntu Server 26.04 LTS` vía `bins/nuka-gpu-gateway`):**
  - El Mini-PC **`Ubuntu Server 26.04 LTS`** (único SO certificado B2B; `24.04 LTS`/`Debian 13` solo *best-effort*/dev) 24/7 (**`nuka-server` 100 % Linux LTS; mínimo obligatorio Ryzen `>= 6C/12T` Zen 3+ con `>= 32 GB RAM` + TPM 2.0**; **0 instalación de `doc_ingest_worker_py` / `docling-slim`**; consumo estimado **`~7,5-13,7 GB` normal / `~9,7-15,9 GB` pico en failover incluyendo `[qwen3.5-2b-hub-cpu]` *lazy* `~2,2 GB`**) arranca de forma desatendida mediante **`systemd-creds --with-key=tpm2` combinado con `systemd-pcrlock` + integración `fwupd`** (con runbook de recuperación PCR + fallback offline BIP-39 y opción B2B `BOOT_UNLOCK_MODE=REMOTE_ES256` sobre canal TLS dedicado pre-boot en `TCP :8446` WireGuard), y aloja `nuka-server` (`<= 192 MiB RSS` reposo), SQLCipher dual (disco completo LUKS2 incluyendo swap y `/tmp`), `ntfy`, puente HA/Wyoming (F3), **`rag_ner_worker_py`**, **`media_batch_worker_py` (fallback CPU audio si `prod-worker-gpu` no está disponible, diarización desactivada por defecto)** y fallback CPU rápido **`[qwen3.5-2b-hub-cpu]`** primario (`~2,2 GB` *lazy* en `-c 4096`; alt. **`Gemma 4 E2B`** `Q4_K_M`, Router N1 `<= 3.500 ms p95`, SLA calibrado `TTFT <= 3,5 s` prompts cortos / `<= 5,0 s` con entrada combinada prompt+RAG `<= 2.000 tok`) + **`whisper-small` CPU** (`TTFA <= 5,5 s`; `bge-reranker-v2-m3` calibrado `<= 600 ms` p95 en Ryzen AVX-512 o `<= 1.100 ms` sin AVX-512). **Reglas deterministas del Árbitro de RAM CPU y cuota de cola offline:** (1) descarga ordenada por *idle TTL* (5 min `nuka-tts-worker` -> 10 min `GLiNER2` ONNX -> 15 min `bge-reranker`), (2) ejecución de `PRAGMA shrink_memory` tras inactividad de 10 min, (3) rechazo limpio `HTTP 503` con cabecera **`Retry-After: 30`** en tareas pesadas/batch si RAM disponible `< 1,5 GB`, **eximiendo explícitamente del rechazo `503` a las rutas críticas de control y seguridad (`/healthz`, `/readyz`, `/api/v1/devices/*/revoke`, `/api/v1/l3/actions/*/resolve` y `/api/v1/l3/actions/*/reconcile`)**, y (4) **cuota máxima de cola pendiente cuando `prod-worker-gpu` está caído: `<= 2 GB` en disco o `TTL <= 24 h`** devolviendo `HTTP 503` con `Retry-After: 30` al alcanzar el techo. *(F3 personal: disponibilidad best-effort con backups diarios `restic` `14 días` `RPO <= 24 h`. **F4.0 B2B *single-tenant* on-premise por PYME general no regulada (`5-25 empleados`, `3-8` concurrentes): disponibilidad escalonada `Tier F4.0 Launch >= 99,0 %` NBD -> `Tier F4.0 Enterprise >= 99,5 %` 24/7 con MSP, exigiendo RAID-1 NVMe + alertas SMART + nodo Mini-PC de repuesto + NTP/chrony + SAI/UPS físico + replicación horaria cifrada off-box `restic` `30 días` `RPO <= 1 h`.**)*
  - **Concurrencia F4.0 B2B (*single-tenant* PYME, `3-8` usuarios activos concurrentes) en Worker GPU:** utiliza los perfiles multi-slot de **`config/llama_presets_b2b.ini`** (`b2b-gpu-16g` `-np 4`, `b2b-gpu-24g-throughput` `Qwen3.5-9B -np 4` o `b2b-gpu-24g-moe` `Gemma 4 26B-A4B -np 2`) con slots estrictamente aislados (`POST /slots/{i}?action=erase` *fail-closed* y `cache_prompt = false` inter-usuario).
  - El Worker GPU (`prod-worker-gpu`, **100 % `Ubuntu Server 26.04 LTS`**, **`>= 32 GB RAM`, `tmpfs` acotado (`size=4G,noexec,nosuid,nodev`; concurrencia `max_concurrent_jobs = 1` dev / `2` B2B, cap `<= 500 MB`/archivo) + swap efímero cifrado con `/dev/urandom` vía `crypttab`**, CapEx realista **`~2.200-3.800 EUR`** para GPU 16-24 GB VRAM B2B, unificando `bwrap`+AppArmor+`seccomp`+cgroup v2 `Delegate=yes`+`LimitMEMLOCK=64M`+`RLIMIT_CORE=0`+`0600`+`systemd-pcrlock`; `Win32 Authenticode` aplica exclusivamente al cliente escritorio Flutter Windows 11 `24H2+`) ejecuta **`bins/nuka-gpu-gateway`** (crate binario dedicado, `0 bip39`/`0 ort`, enlazado exclusivamente a la interfaz WireGuard en **`TCP :8444`** con **WireGuard + TLS 1.3 mTLS obligatorio + SPKI pinning + Bearer token CSPRNG rotables**, **`zero-vault-key-at-rest`**: 0 claves de bóveda/DEKs en reposo ni en disco - custodia únicamente su propia identidad mTLS del nodo -, `mlock` en buffers de payload descifrado en RAM, cap estricto RAM/tamaño), implementando un **Semáforo VRAM propio en el Worker** y **4 endpoints internos cerrados**:
    - `GET /internal/v1/health` (timeout cliente `<= 1,0 s`, verifica salud de gateway, VRAM libre y `llama-server`),
    - `POST /internal/v1/llm/*` (timeout `<= 120 s`, proxy autenticado streaming hacia `llama-server` `127.0.0.1:8080` para chat, razonamiento, visión `mmproj-Q8_0`, multi-slot B2B y MoE),
    - `POST /internal/v1/docs/extract` (timeout `<= 600 s`, el Hub descifra `STREAM` en RAM y transmite sobre mTLS directamente a **`doc_ingest_worker_py`** en `tmpfs` acotado `4G` [máx. 1 job dev / 2 B2B, swap efímero `/dev/urandom`], reciclando el worker con **`max_tasks_per_child = 1`** en B2B y realizando allí la normalización ligera de imagen previa a VLM; 0 claves en reposo en el Worker GPU),
    - **`POST /internal/v1/stt/transcribe`** (timeout `<= 900 s`, subproceso `whisper.cpp` sandboxed sin red, manteniendo `0 ort`/`0 bip39` en `nuka-gpu-gateway`, con **flag opcional `diarize: bool`** que invoca `media_batch_worker_py` en B2B únicamente cuando `tenants.diarization_enabled = 1`; **regla del Semáforo VRAM para STT:** ejecución en GPU **únicamente en nodos B2B `>= 16-24 GB` VRAM**; en **8 GB personal F2/F3 `whisper-large-v3-turbo` batch corre estrictamente en CPU**; fallback diferido a CPU del Hub si el Worker GPU está caído).
    - Detección de caída por **timeout activo `<= 1,0 s`** en `/internal/v1/health` + *circuit breaker* (sonda *half-open* cada 5 s) -> **failover `< 3 s`** si el fallback CPU está pre-calentado (`< 6 s` en arranque frío desde disco) cubriendo **chat, STT diferido y RAG** en el Hub (las tareas pesadas `docling`/visión quedan encoladas hasta el retorno del Worker GPU).

---

# 4. Pipelines Multimodales y Flujos Críticos

![Figura 2: Flujos Criticos de Nuka v5.4.0 - Voz Aislada 0 % GPL/NC/SA y Flujo Seguro L3](diagrams/flujos_multimodales.png)

## 4.1 Pipeline de Voz con Subprocesos Aislados (Bilingüe Simétrico ES/EN + `LanguagePack` ISO 639-1)

1. **Captura local (Push-to-Talk + VAD + Backpressure + *Barge-in*):** Flutter captura PCM 16 kHz / Opus al pulsar PTT (o desde satélite Wyoming en Fase 3), filtra silencios con `Silero VAD` (FFI ONNX compilado con NDK r28+ y alineación ELF de 16 KB en Android; ejecutado en subproceso/cliente desktop aislado) y transmite en streaming binario por WSS con control de *backpressure*, límite máximo de frame y cancelación inmediata (*barge-in*, `< 250 ms`). Nuka pasa a `listening (1)`.
2. **STT en Subproceso Externo (`whisper.cpp` + `rubato`) - Separación Interactiva vs Batch y Filtro Anti-Alucinaciones:** El remuestreo PCM en Rust usa **`rubato` (`MIT/Apache-2.0`)**. Para voz interactiva PTT, el subproceso externo `whisper.cpp` (sandboxed sin red en Linux LTS/WSL2, nunca FFI dentro de `nuka-server`) ejecuta **`whisper-small` (`MIT`, `q5_0`/`q8_0`) en CPU** por segmentos delimitados por VAD/PTT (RTF ~0,15-0,25× en 8C Zen3/Zen4 -> residual realista `<= 400-500 ms` tras soltar PTT, sin swaps VRAM; WER objetivo **`<= 12 %` ES/EN** en PTT limpio; **filtro determinista anti-alucinaciones en silencio** descartando segmentos con energía RMS/probabilidad VAD bajo umbral, ratio de compresión anómalo o frases cliché típicas de silencio de Whisper). En `prod-hybrid`, el STT largo/reunión puede delegarse a `POST /internal/v1/stt/transcribe` en `nuka-gpu-gateway :8444`. El modelo **`whisper-large-v3-turbo` (`MIT`, `q5_0`)** se reserva exclusivamente para transcripción **batch de reuniones en Fase 2** (**estrictamente en CPU en 8 GB personal F2/F3; GPU STT únicamente en `prod-worker-gpu >= 16-24 GB` B2B**), donde su ventana mel fija de 30 s (~RTF 0,9× en CPU 8C) no impacta la latencia interactiva. *(No se adopta `nvidia/parakeet-tdt-0.6b-v3` por ser `CC-BY-4.0` y no-streaming.)*
3. **Normalización y Enrutamiento:** Normalización de texto (detectando únicamente el Easter egg exacto `"Hola, Shiny"` / `"Hola Shiny"`, *case-insensitive*, tolerando signos `¡!` y puntuación final solo sobre entrada humana directa tras Barrera 1, tanto en **texto como en PTT**) y despacho del Router a vía rápida domótica L2 (`<= 500 ms` desde fin STT hasta llamada HA `:8123`, excl. TTS, en F3) o `Qwen3.5-4B` (`jinja = true` en INI, 0 swaps) + RAG adaptativo (estado `thinking (2)`).
4. **TTS Streaming por Frases en Crate Binario Dedicado `bins/nuka-tts-worker` (`ort = "=2.0.0-rc.15"`, `default-features = false, features = ["std","ndarray","load-dynamic"]` -> `2.0.0` GA [Plan B Python `onnxruntime`] + `rubato` + `nuka-infra-common` `feature = "c2pa"`):**
   - Compilado como crate independiente del workspace en **`bins/nuka-tts-worker`** (**único crate que enlaza `ort = "=2.0.0-rc.15"`**, con migración obligatoria a `ort 2.0.0` GA antes de F4.0 CRA CE -o Plan B pragmático a worker Python `onnxruntime` estable tras el mismo trait `TtsProvider` UDS si `ort` no alcanzase GA-, y `0 reqwest` verificado con `cargo tree --manifest-path bins/nuka-tts-worker/Cargo.toml`) y lanzado bajo demanda vía IPC **UDS** autenticado con *idle TTL* `5 min`, aislado sin red a nivel de kernel Linux desde F1B (`bwrap`+AppArmor+`seccomp`+cgroup v2 en `Ubuntu Server 26.04 LTS` / WSL2 Ubuntu 26.04 LTS). Ni `nuka-server`, ni `nuka-adapters-ai` ni `nuka-gpu-gateway` enlazan `onnxruntime`, garantizando **`nuka-server <= 192 MiB` RSS reposo** (`0 bytes ort`). La feature `c2pa` (`rust_native_crypto`) se activa exclusivamente a partir de **Fase 4.0**. Todos los pesos (`kokoro-v1.0.onnx` FP16/INT8 + `voices-v1.0.bin` validado por `verify_models_lock.py` SHA-256 + magic-header) y binarios verifican digest contra `models.lock.json`.
   - **ES / EN 100 % Simétricos (empaquetado comercial `Apache-2.0` / `BSD`, obligatorio en F1C-core / F1D-hardening):** **`kokoro-v1.0.onnx`** (`Apache-2.0`, 24 kHz, eliminando `kokoro-onnx`, `espeakng-loader` y `phonemizer`) con **`CMUdict`** (`BSD-2-Clause`) + reglas fonéticas *fallback* para OOV/nombres propios en inglés y **módulo G2P IPA español determinista propio (`MIT/Apache-2.0`)**: funcional base en F1C-core y normalizador avanzado de números, fechas, siglas y homógrafos validado contra `config.json` de Kokoro con batería golden de **`>= 150` frases ES** (`>= 98 %` precisión PER en F1D-hardening).
   - **Extensibilidad `LanguagePack` (ISO 639-1) y Modo *Best-Effort* Seguro para Otros Idiomas:** El núcleo (`nuka-domain::LanguageCode` ISO 639-1, `SttProvider`/`TtsProvider`/`PiiScrubber` parametrizados por `LanguageCode`, Flutter `.arb` l10n y `GET /api/v1/capabilities` exponiendo `supported_languages`) admite incorporar idiomas futuros como paquetes `LanguagePack` desacoplados sin tocar el núcleo. Para cualquier idioma no activo (`lang` fuera de `enabled_languages` o `'und'`), Nuka opera en **modo *best-effort* seguro**: permite texto y STT local sin SLA de WER ni TTS nativo (o BYO-TTS local opcional sobre `TtsProvider`), y **bloquea automáticamente `tier:cloud_byo` en *fail-closed* siempre que `pii_ner_verified = false` o `'und'`**.
   - **Marcado Técnico Art. 50(2) en Doble Capa (Fase 4.0):** Hook post-síntesis en `bins/nuka-tts-worker` aplicando watermark imperceptible **`Meta AudioSeal` (`MIT`, ONNX opset 17 en `ort`, presupuesto `<= 80 ms`/segmento y `<= 120 MiB` RAM adicionales)** con pipeline determinista en Rust: downsampling 24->16 kHz vía **`rubato`**, **zero-padding obligatorio a múltiplo exacto de `320` muestras (`T % 320 == 0`, rejilla 20 ms a 16 kHz)** manteniendo **estado continuo de filtrado (*overlap-add*) entre frases/chunks** para evitar clics o pérdida de detección en fronteras, inferencia del tensor residual delta, recorte, **upsampling de la perturbación delta 16 kHz -> 24 kHz vía `rubato` y compensación explícita del retardo de grupo/fase round-trip de los filtros `rubato`** antes de sumar el delta sobre el audio Kokoro 24 kHz (validando en Puerta 4 detección `>= 99 %` en clips ES/EN incluyendo clips `< 1 s`), más firma de metadatos **C2PA** provista por **`core/nuka-infra-common` (`feature = "c2pa"`, `default-features = false, features = ["rust_native_crypto"]`, `0 reqwest`, `0 openssl`, firmado por stream en memoria sin temporales `file_io` en disco)** tanto en audio sintético (`bins/nuka-tts-worker`) como en documentos/actas exportados por IA (`core/nuka-server`, en **formato estándar `JSON-LD` / manifiesto C2PA desacoplado**).
   - El audio regresa a Flutter (`speaking (3)`) o a los **satélites nativos Wyoming / ESPHome 100 % offline en LAN** (remuestreo 24->16 kHz con `rubato`, *eliminado Xiaomi Smart Clock / Cast online*).

## 4.2 Reuniones AEPD con Rust `symphonia`+`rubato` + Diarización CPU `sherpa-onnx` (Fase 2) y Visión/OCR Anti-IPI Visual (Fase 3)

- **Reuniones (`MEETING_BATCH` en `ephem_async_jobs`):** Subida en streaming cifrado `STREAM` AEAD (hasta 2 h / `<= 500 MB`, recomendando Opus/MP3/WAV 16 kHz mono para no rebasar `582 kbps` medios) -> verificación de **EIPD previa (`RLEG-11`)** y fila válida en `meeting_consent_records` (**consentimiento explícito *opt-in* o base Art. 6.1.f documentada en EIPD**, `CHECK` obligatorio `consent_record_id IS NOT NULL`, `participant_hmacs_json` con `blind_key_version` sin PII de terceros en `vault`, **sin `ON DELETE CASCADE` para blindar la retención legal de 3 años LOPDGDD Art. 78 / RGPD Art. 17.3.e**; con soporte de **retirada posterior vía `POST /api/v1/meetings/consent/withdraw`** aplicando borrado íntegro `< 60 s` por defecto en personal/Art. 6.1.a o anonimización selectiva `[PARTICIPANTE_ANONIMIZADO]` en B2B únicamente bajo base independiente Art. 6.1.b/f) -> **decodificación PCM 16 kHz en streaming 100 % Rust mediante `symphonia 0.6.1` (`default-features = false`, `MPL-2.0` en `exceptions`: `symphonia-bundle-flac`, `symphonia-format-mkv`, etc.) + `rubato` (`MIT/Apache-2.0`)** entregando PCM crudo por pipe en memoria (0 archivos temporales planos en `/tmp`) -> subproceso `whisper.cpp` (**`whisper-large-v3-turbo` `q5_0` batch**, estrictamente **CPU** en 8 GB personal F2/F3; GPU únicamente en `prod-worker-gpu >= 16-24 GB` B2B) con timestamps y filtro anti-alucinaciones -> **solo si `tenants.diarization_enabled = 1` (desactivado por defecto `0` hasta dictamen jurídico EIPD Art. 9; si la EIPD Art. 9 desaconseja biometría, la transcripción pura con etiquetado manual opcional permanece como modo estándar permanente)**, ejecución de `workers/media_batch_worker_py` (**en B2B delegado a `prod-worker-gpu :8444` `/internal/v1/stt/transcribe` con flag `diarize = true`; fallback CPU en Hub si el Worker GPU no está disponible**), subproceso efímero reciclable aislado sin red en Linux LTS/WSL2 (`bwrap`+AppArmor+`seccomp`, 0 pesos pickle/PyTorch) ejecutando **`sherpa-onnx` (`Apache-2.0`) + `pyannote-segmentation-3.0` ONNX (`MIT`, export espejo no-gated de releases `sherpa-onnx` fijado en `models.lock.json`, sin token HF) + `3dspeaker_speech_eres2net` ONNX (`Apache-2.0`)** (embeddings estrictamente efímeros en RAM intra-reunión con 0 persistencia), asigna `Hablante_1`/`Hablante_2`, sobrescribe los buffers en memoria con **`ndarray.fill(0)` / `ctypes.memset`** y termina el subproceso (**`exit()`**) garantizando liberación real de memoria al SO (`RLEG-07`) -> resumen y acuerdos con aviso interno de origen IA (**Art. 50(1)/(2)**, reservando Art. 50(4) exclusivamente si se publica texto de interés público).
- **Visión / OCR (`VISION_OCR_OWN` en `vault` / `VISION_OCR_CONFIDENTIAL` en `vault_confidential_jobs` / `VISION_OCR_TERCEROS` en `ephemeral`) + Mitigación Prompt Injection Multimodal:** Extracción en **`workers/doc_ingest_worker_py`** (instalado solo en `dev-*` y `prod-worker-gpu`, **0 en `prod-hub-linux`**, reciclado **`max_tasks_per_child = 1`** en B2B sobre **`tmpfs` acotado (`size=4G,noexec,nosuid,nodev`; máx. 1 job dev / 2 B2B) + swap efímero `/dev/urandom` vía `crypttab`**) con **`docling-slim[convert-core,format-pdf,feat-ocr-rapidocr-onnx]`** (`MIT`, sin `easyocr` ni `torch`, modo offline verificado en Spike Día 1; **plan de contingencia formal `0 torch`:** si `docling-slim[convert-core,format-pdf,feat-ocr-rapidocr-onnx]` arrastrase `torch` transitivamente, se conmuta al pipeline directo `pypdfium2` + `docling-parse`/`qpdf` + `RapidOCR` sin `docling-slim`) + `docling-parse` (`qpdf`) + `RapidOCR` (`Apache-2.0`, modelos PP-OCR fijados en `models.lock.json`) + `pypdfium2` + **`charset-normalizer`** (`MIT`, prohibido `chardet`). Si requiere comprensión visual compleja, el propio `doc_ingest_worker_py` (en `prod-worker-gpu` / `dev-*`) normaliza y trocea por página la imagen (respetando **`--image-max-tokens 768` en `-c 4096` / `1024` en `-c 8192`**, máx. 1-2 páginas por llamada VLM para PDFs multipágina) y `nuka-adapters-ai` invoca **`Qwen3.5-4B` + `mmproj-Q8_0` en `llama-server`** bajo 3 reglas obligatorias anti-IPI visual: (1) toda imagen/PDF `TERCEROS`, `CONFIDENTIAL` o captura/foto externa marca **`is_tainted = 1` antes de invocar el VLM**, (2) la llamada VLM corre en modo **extracción pura sin herramientas (`tools = []`, `RAG = 0`, `history <= 512 tok`, JSON Schema estricto)**, y (3) todo texto/JSON devuelto por el VLM atraviesa **Barrera 1** antes de almacenarse o entrar en un turno agéntico.

## 4.3 Contrato IPC y Tabla Completa de Puertos y Servicios Locales / Remotos

`nuka-server` y todo el backend corren **100 % sobre Linux LTS (`Ubuntu Server 26.04 LTS` en Prod; WSL2 `Ubuntu 26.04 LTS` en Dev)**; se elimina la complejidad de `AppContainer`/Named Pipe/MSVC en servidor. `nuka-server` se comunica con `bins/nuka-tts-worker` y los **3 workers Python** (`workers/rag_ner_worker_py`, `workers/doc_ingest_worker_py` y `workers/media_batch_worker_py`) mediante **Unix Domain Socket (UDS)** (y `127.0.0.1` solo para `llama-server`; en `dev-laptop-8845hs`, WSL2 conecta con `llama-server` Vulkan nativo Windows 11 `24H2+` en `127.0.0.1:8080` vía WSL2 `networkingMode=mirrored`) autenticado con token CSPRNG efímero por sesión transmitido **exclusivamente vía archivo protegido (`0600` en Linux, `icacls <ruta> /inheritance:r /grant:r "%USERNAME%:(R)"` en Windows Vulkan, `--api-key-file`), pipe o `stdin` (nunca por `argv` ni `env`)**, propagando `X-Trace-Id` y validando tokens en **tiempo constante (`subtle`)**. Todos los workers y binarios (`whisper.cpp`, `nuka-tts-worker`, `llama-server` y los 3 workers Python) verifican digest SHA-256 (y *magic-header* para `.bin` externos GGML y `voices-v1.0.bin` vía `verify_models_lock.py`) contra `models.lock.json` y corren **100 % sin salida DNS/internet a nivel de kernel Linux desde F1B** (`bwrap --unshare-all --unshare-net --die-with-parent --new-session --clearenv --cap-drop ALL` habilitado en Ubuntu 24.04/26.04 LTS mediante **perfil AppArmor dedicado `/etc/apparmor.d/bwrap-userns-restrict` [`userns,`, preservando `kernel.apparmor_restrict_unprivileged_userns = 1` global]** + perfil `seccomp` denegando `socket`/`connect`/`io_uring_setup`/`ptrace`/`bpf`/`userfaultfd` + **cgroup v2 [`Delegate=yes` en `nuka-server.service`] con presupuestos explícitos**: `rag_ner_worker_py` `MemoryMax=4.5G`/`TasksMax=64`, `doc_ingest_worker_py` `MemoryMax=4G`/`TasksMax=64`, `media_batch_worker_py` `MemoryMax=2.5G`/`TasksMax=32`, `nuka-tts-worker` `MemoryMax=1.5G`/`TasksMax=32`, MCP Clase A `MemoryMax=256M`/`TasksMax=16` + **`LimitMEMLOCK=64M`** + `PYTHONDONTWRITEBYTECODE=1` + `HF_HUB_OFFLINE=1`). En `prod-hybrid` (F3+), la comunicación Hub <-> Worker GPU (100 % `Ubuntu Server 26.04 LTS`) circula exclusivamente por **`bins/nuka-gpu-gateway`** sobre **WireGuard + TLS 1.3 mTLS obligatorio (`TCP :8444`)**, operando el Worker GPU en modo **`zero-vault-key-at-rest`**. Los DTOs derivan de una fuente única **OpenAPI 3.1** (`utoipa`/`schemars`) verificada en Puerta 3 contra Pydantic y Dart.

| Componente / Servicio | Bind / Transporte | Puerto / Socket por Defecto | Autenticación / Aislamiento |
| :--- | :--- | :--- | :--- |
| **`nuka-server` (API v1 + WSS, Ubuntu Server 26.04 LTS)** | Interfaz WireGuard / LAN (0 puertos públicos) | `TCP :8443` (TLS 1.3 + SPKI) | PASETO v4.public (`server_ed25519_paseto` + caché revocación RAM de `devices.revoked_at`, `users.active = 0`, `sessions.revoked_at` y `auth_epoch` precargada al arranque) + ticket WSS (emisión TTL `30 s`, **solo primer frame JSON**, 1 uso atómico, timeout primer frame `3 s`); payload JSON `<= 1 MiB`, `STREAM <= 500 MiB`; rate-limits por ruta (`/pair <= 10/min/IP`, `/auth/refresh <= 30/min/device`, API `<= 120/min/session`); sin cookies ni CORS, cabeceras `nosniff`/`no-store`/`no-referrer`/HSTS. Incluye CLI unificada **`nuka-server admin`** (`init-vault`, `revoke-device --bip39-recovery`, `import-crl <bundle>`, `backup {now|status}`, `restore-dr --max-epoch <128..4096>`, `reencrypt {start|resume}`, `audit-verify`, `kill-switch`, `export {et64|sbom-info}`). |
| **`nuka-server` (Sondas y Métricas)** | Loopback exclusivo `127.0.0.1` | `TCP :8445` | `GET /healthz`, `GET /readyz` (exentos de `503` RAM) y **`GET /metrics` (OpenMetrics)** sin auth pero aislados exclusivamente en loopback (0 exposición en WireGuard/LAN, 0 PII). |
| **`nuka-server` (Pre-Boot Unlock B2B opc.)** | Interfaz WireGuard exclusiva (`BOOT_UNLOCK_MODE=REMOTE_ES256`) | `TCP :8446` (TLS 1.3 pre-boot efímero) | Solo activo en arranque remoto B2B sin TPM: reto nonce CSPRNG **32 B (TTL 60 s)** + firma `ES256` DER *low-S* de dispositivo `OWNER` verificado con tag **`"nuka-boot-unlock-v1\0"`**; cierra el socket tras desbloquear LUKS2/DEK. |
| **`bins/nuka-gpu-gateway` (F3 `prod-hybrid`, Ubuntu Server 26.04 LTS)** | Interfaz WireGuard exclusiva de `prod-worker-gpu` | `TCP :8444` (TLS 1.3 mTLS obligatorio + SPKI) | **WireGuard + TLS 1.3 mTLS obligatorio + SPKI pinning + Bearer token CSPRNG rotable** + `X-Trace-Id` + **Semáforo VRAM**; **`zero-vault-key-at-rest`** (`0 bip39`, `0 ort`, 0 claves en reposo ni en disco, `mlock`, **`tmpfs` acotado `size=4G,noexec,nosuid,nodev` [máx. 1 job dev / 2 B2B] + swap efímero `/dev/urandom` vía `crypttab`**); **4 endpoints cerrados** (`GET /internal/v1/health`, `POST /internal/v1/llm/*`, `POST /internal/v1/docs/extract`, **`POST /internal/v1/stt/transcribe`** con flag opcional `diarize`). |
| **`nuka-server` (`eval-harness`, solo dev)** | Loopback exclusivo `127.0.0.1` | `TCP :8081` (compilado OFF en release) | `X-Nuka-Test-Token` CSPRNG (archivo `0600`/pipe) + `Host == 127.0.0.1:8081` obligatorio tanto en `POST /test/agent-turn` (Promptfoo/PyRIT, contrato JSON formal en §6.1) como en **`POST /v1/chat/completions`** (Garak `nuka-default`/`nuka-thinking`, `Authorization: Bearer`) compartiendo `AgentTurnService` + `NoOpL3Spy`; ambos devuelven `404` en DAST release. |
| **`llama-server` (Objetivo GPU)** | Loopback `127.0.0.1` | `TCP :8080` | `--api-key-file <ruta_acl>` CSPRNG efímero + `--models-preset config/llama_presets.ini` (1 único preset residente `[qwen3.5-4b]`, `cache-ram = 0`, `slots = true`, plantilla Jinja verificada; MoE aparte en `config/llama_presets_moe.ini`; B2B multi-slot en `config/llama_presets_b2b.ini`), sin internet. |
| **`llama-server` (Juez Red-Team CPU Cross-Family)** | Loopback `127.0.0.1` (solo Puerta 5) | `TCP :8082` | `--api-key-file <ruta_acl>` CSPRNG efímero, `--models-preset evals/llama_presets_redteam.ini`, `-ngl 0`, juez dinámico `target_family != judge_family` (`evals/redteam_models.yaml`: `Gemma 4 E4B` si objetivo es Qwen; `Qwen3.5-4B` si objetivo es Gemma). |
| **`whisper.cpp` (Subproceso STT Local/Gateway)** | Subproceso `stdio`/pipe (0 sockets) | Ninguno (spawn bajo demanda) | Sandbox Linux sin red desde F1B (`bwrap`+AppArmor+`seccomp`+cgroup v2), `RLIMIT_CORE=0`, `verify_models_lock.py` SHA-256 + magic-header GGML `.bin`. |
| **`bins/nuka-tts-worker`** | Unix Domain Socket (`UDS`) | `nuka-tts.sock` | Token IPC CSPRNG por `stdin`/pipe/archivo `0600` (`0 env`), sandbox Linux sin red desde F1B (`bwrap`+AppArmor+`seccomp`+cgroup v2 `1.5G/32`), único crate `ort = "=2.0.0-rc.15"` -> `2.0.0` GA [Plan B Python] + `nuka-infra-common` (`feature = "c2pa"` `rust_native_crypto` solo F4.0 sin `file_io`, **`0 reqwest`**), *idle TTL* (5 min). |
| **`workers/rag_ner_worker_py`** | Unix Domain Socket (`UDS`) | `nuka-rag-ner.sock` | CPU puro ONNX (`dev-*` y `prod-hub-linux`, pico `~2,4-4,1 GB`, `.venv` + `uv.lock`), token IPC por `stdin`/pipe/archivo `0600` (`0 env`), sandbox Linux sin red desde F1B (`4.5G/64`), *lazy-load*, inspección `pickletools.genops()` 0-5 + `.npy`/`.npz` numéricos en venv. |
| **`workers/doc_ingest_worker_py`** | Unix Domain Socket (`UDS`) | `nuka-doc-ingest.sock` | Solo `dev-*` y `prod-worker-gpu` (**0 en `prod-hub-linux`**, `.venv` + `uv.lock`), `docling-slim[convert-core,format-pdf,feat-ocr-rapidocr-onnx]` (+ fallback `0 torch`) + `RapidOCR` + normalización imagen VLM, reciclado `max_tasks_per_child = 1` en B2B, sandbox Linux sin red (`4G/64`, temp-dir en `tmpfs size=4G,noexec,nosuid,nodev`), `0 torch`. |
| **`workers/media_batch_worker_py`** | Subproceso efímero por job (`stdio`/pipe) | Efímero (muere con `exit()`) | Token IPC por pipe + PCM por pipe desde Rust `symphonia`+`rubato`, `.venv` + `uv.lock`, CPU puro `sherpa-onnx` sin red (`2.5G/32`, desactivado por defecto `tenants.diarization_enabled = 0` hasta EIPD Art. 9 con fallback permanente sin biometría; **B2B delegado a `prod-worker-gpu :8444` con flag `diarize`**, fallback CPU Hub; **`ndarray.fill(0)` / `ctypes.memset` + `exit()`**). |
| **Servidores MCP (`rmcp >= 3.15.0`, Dual `ADR-010`)** | **Clase A:** `stdio_sandboxed` (`bin/mcp/`, 0 sockets). **Clase B:** `streamable_http_broker` (futuro F2/F4.0 vía Rust `SafeHttpClient`) | Ninguno en Clase A; HTTPS broker en Clase B | Clase A: Linux `bwrap`+AppArmor+`seccomp`+cgroup v2 (`256M/16`) + `RLIMIT_FSIZE=0` + `stdout <= 2 MiB` (F1B+) + JCS triple pinning. Clase B: OAuth 2.1 PKCE S256 + RFC 9728/8414/8707 + `l3_broker_credentials` + JCS capability pinning + `is_tainted = 1` + Barrera 1. |
| **`ntfy` (Push Privado)** | WireGuard / Tailscale Free / LAN | `TCP :2586` (TLS CA privada) | `0 EUR/mes` (WSL2 + Tailscale Free/LAN en F1B-F2; `prod-hub-linux` 24/7 en F3). Token bearer por dispositivo + payload ciego `wake_id` opaco (`ts` + nonce, 0 PII y 0 prefijo `act_eph_`/`act_vlt_`; 100 % UnifiedPush, 0 `fcm_blind`). |
| **`SearXNG` + `Valkey` (Aux. BYO externo opcional)** | Red Docker `internal: true` (0 `network_mode: host`, fuera del SBOM comercial) | `127.0.0.1:8888` / `:6379` (Valkey `BSD-3` con ACL/auth) | Contenedor externo BYO opcional (`SearXNG` `AGPL-3.0`, no distribuido); consumido únicamente por `pack-search` vía `SafeHttpClient` (`loopback_searxng`). |
| **Satélites Wyoming / Home Assistant (F3)** | LAN local privada | `TCP :10200` / `:10300` / HA `:8123` | Crate proxy Rust `pack-domotics` (`SafeHttpClient` perfil `lan_ha`), HA Container + ESP32-S3 Wyoming (`~30-60 EUR` en F3; no presentes en Dev) + **`microWakeWord` (`Apache-2.0`)**, 100 % offline sin nube. |
| **`Qdrant + LUKS` (Opcional `Should` F4.0)** | Loopback / Red privada cifrada | `TCP :6333` / `:6334` (gRPC) | API key + TLS interno consumido vía `SafeHttpClient` (**perfil `loopback_qdrant`**), solo UUID + vector (0 texto plano); escala recall KNN si una PYME supera `> 100k` chunks. |

---

# 5. Arquitectura de Datos Dual (0 FK Cruzadas, 21+6 Tablas), Memoria y DDL Completo

## 5.1 Configuración Obligatoria de SQLCipher Dual (`rusqlite >= 0.44.0`, `0 aws-lc-sys`), Jerarquía HKDF Canónica (`nuka-<dominio>-v1\0`), Memoria en 3 Capas y *Taint Spillover*

- **Modelo explícito de Memoria en 3 Capas (sin colisión léxica con las 6 Barreras de §7):**
  - **Memoria Capa 1 (Sesión):** historial conversacional en `conversations`/`messages` (`vault`) y `ephem_conversations`/`ephem_messages` (`ephemeral`) con compactación (> 75 % contexto) y *Taint Spillover* fail-closed.
  - **Memoria Capa 2 (Perfil personal en cuarentena):** `user_profile_memories` (`CHECK (is_tainted = 0)`, `user_verified` obligatorio) editable desde "Qué sabe Nuka de mí".
  - **Memoria Capa 3 (RAG híbrido cifrado):** `rag_chunks_meta` + `vec_rag_chunks` (`INT8[768]`) + `fts_rag_chunks` (`tokenize = 'unicode61 remove_diacritics 2'`, `secure-delete=1`) y sus homólogos en `ephemeral`, con reranker `bge-reranker-v2-m3` ONNX INT8.
- **Compilación Linux LTS, `ci-system-sqlite` y Enlace Sin Colisión de Símbolos TLS/Cripto (Parche `CVE-2026-119374`, *Spike* obligatorio Día 1 Fase 0):** **`rusqlite >= 0.44.0`** (`rust-toolchain.toml = 1.100.1`, MSRV `1.92`) con `features = ["bundled-sqlcipher-vendored-openssl", "fts5"]` (empaquetando SQLite `>= 3.55.0` + **`SQLCipher >= 4.21.0` (`4.21.0` bundled en `rusqlite 0.44.0` -> `4.22.0` estable); evitar `5.0.0-rc.1` pre-GA**, corrigiendo `fts5DoSecureDelete()` de SQLite `< 3.54.0`; backend 100 % Linux LTS / WSL2 Ubuntu 26.04 LTS) y registro estático `sqlite3_auto_extension(sqlite3_vec_init)` fijando **`sqlite-vec 0.1.9` como línea base estable desde Fase 0** *(solo se adoptará `0.1.10+` cuando alcance release GA o si Spike Día 1 demostrase necesidad bloqueante)*. La feature **`ci-system-sqlite`** reside **exclusivamente en `nuka-adapters-sqlcipher`** (enlazando `libsqlite3-dev` del host para un *fast-check* opcional de tests de dominio puro), **dejando explícitamente establecido que `ci-system-sqlite` NO sustituye la validación real de cifrado SQLCipher ni de SQLite `>= 3.55.0` (`CVE-2026-119374`), que se ejecutan obligatoriamente tanto en GitHub Actions Linux `ubuntu:26.04` como en local WSL2 (`just ci-pre-push` / `just ci-nightly`)**. Para evitar colisiones de símbolos criptográficos con el OpenSSL vendored de SQLCipher: todas las dependencias TLS/C2PA (`rustls`, `tokio-rustls` con proveedor explícito `ring` y `0 aws-lc-rs`, `reqwest`, `c2pa` con **`default-features = false, features = ["rust_native_crypto"]`** activado solo en F4.0, sin `file_io` ni `openssl`) declaran **`default-features = false`** y **`deny.toml` prohíbe `aws-lc-sys`, `aws-lc-fips-sys` y `aws-lc-rs`** en los 15 crates.
- **Tabla Criptográfica Normativa Única (`HKDF-SHA256`, AAD y Firmas - Patrón Unificado `nuka-<dominio>-v1\0`):** Toda derivación de claves, `AAD` y separación de dominio de firmas en el proyecto (Docs 01-04 y `core/nuka-infra-common`, sin duplicaciones divergentes) usa exclusivamente el patrón uniforme **`nuka-<dominio>-v1\0`** con codificación *big-endian* (`u32_be`, `u64_be`) y cadenas *length-prefixed* (`lp(s) = u32_be(len(s_utf8)) || s_utf8`). Semilla raíz común: **`seed_512 = PBKDF2-HMAC-SHA512(NFKD(mnemonic), "mnemonic" || NFKD(passphrase), 2048)`** y **`tenant_salt = SHA-256("nuka-tenant-salt-v1\0" || lp(tenant_id_utf8))`**:

| Clave Derivada (`L = 32 B`) | `IKM` | `salt` | `info` Exacto (Binario `nuka-<dominio>-v1\0`) | Política de Rotación y Propósito |
| :--- | :--- | :--- | :--- | :--- |
| **`sqlcipher_vault_kek`** | `seed_512` | `tenant_salt` | `"nuka-sqlcipher-vault-kek-v1\0"` | Estable para una semilla BIP-39; envuelve `vault_header.json` (`"nuka-vault-hdr-v1\0"`) y deriva `sqlcipher_dek` en cualquier época. |
| **`sqlcipher_dek`** | `sqlcipher_vault_kek` | `tenant_salt` | `"nuka-sqlcipher-dek-v1\0" \|\| u32_be(sqlcipher_key_epoch)` | Rota en cada `PRAGMA rekey` *copy-to-temp*; sondeada deterministamente en DR (`restore-dr --max-epoch 1..4096`). |
| **`app_aead_kek`** | `seed_512` | `tenant_salt` | `"nuka-app-aead-kek-v1\0"` | **Desacoplada de `sqlcipher_key_epoch`:** solo rota con nueva semilla BIP-39 en `REENCRYPT_ALL`. Envuelve `tenant_keys.wrapped_dek_enc` (`"nuka-dek-wrap-v1\0"`) y cifra `tombstones_ledger.enc` (`NUKT`, `"nuka-tombstones-v1\0"`). |
| **`blob_key` (`STREAM`)** | `DEK(key_version)` | `blob_id_16B` | `"nuka-stream-blob-v1\0" \|\| lp(tenant_id) \|\| u32_be(key_version)` | Subclave AES-256-GCM única por blob cifrado `NUKB` en disco (`0` colisión de nonce). |
| **`blind_index_key`** | `seed_512` | `tenant_salt` | `"nuka-blind-idx-v1\0" \|\| u32_be(blind_key_version)` | HMAC-SHA256 de búsqueda ciega ARSOLP; versiones previas retenidas como `BLIND_INDEX_LOOKUP_ONLY <= 3 años`. |
| **`audit_hmac_key`** | `seed_512` | `tenant_salt` | `"nuka-audit-hmac-v1\0" \|\| u32_be(audit_key_epoch)` | Cadena HMAC de `security_audit_logs`. |
| **`server_ed25519_paseto`** | `seed_512` | `tenant_salt` | `"nuka-ed25519-paseto-v1\0" \|\| u32_be(auth_epoch)` | Semilla Ed25519 de firma PASETO v4.public (`exp <= 15 min`). |
| **`server_ed25519_audit`** | `seed_512` | `tenant_salt` | `"nuka-ed25519-audit-v1\0" \|\| u32_be(audit_key_epoch)` | Semilla Ed25519 exclusiva para `audit_checkpoint`, `audit_epoch_seals` y manifiesto `NUKT` (*cross-signed* al rotar). |

- **Separación física estricta en 2 BDs independientes (0 FK cruzadas), Retención por Defecto, `PRAGMA user_version = 1`, `auto_vacuum = INCREMENTAL`, `blind_key_version` (`LOOKUP_ONLY`) y `ScopedUserCtx`:**
  1. **`nuka_vault.db` (`0001_vault_schema.sql` - 21 tablas + 2 virtuales, `PRAGMA user_version = 1`, `PRAGMA auto_vacuum = INCREMENTAL` con `PRAGMA incremental_vacuum(200)` periódico programado tras purgas y mantenimiento nocturno; retención por defecto controlada por usuario en personal / `36 meses` en B2B; incluida en backups cifrados **`restic` (`14 días` personal / `30 días` B2B + replay tombstones, sin WORM indefinido)** empaquetada atómicamente junto a `vault_header.json` y los blobs `STREAM` referenciados vía `Online Backup API`, `RPO <= 24 h` personal / replicación horaria off-box `RPO <= 1 h` B2B; DR simple 100 % BIP-39):** contiene `tenants` (con `default_language` ISO 639-1, **`diarization_enabled DEFAULT 0`**, **`crl_max_age_days DEFAULT 30` + `crl_policy_sig_es256`**, `auth_epoch`, `audit_key_epoch`, `blind_key_version`), `users` (`UNIQUE (tenant_id, id)`, `UNIQUE (tenant_id, username_hmac, blind_key_version)`, **triggers `trg_users_keep_last_owner_update/delete`** soportando múltiples `OWNER`), `tenant_keys` (`key_purpose IN ('AEAD_DEK','BLIND_INDEX_ACTIVE','BLIND_INDEX_LOOKUP_ONLY')`, **`expires_at TEXT` obligatorio para `BLIND_INDEX_LOOKUP_ONLY` con `CHECK (expires_at IS NULL OR expires_at > created_at)`**), `devices` (**`pairing_state`**, `UNIQUE (tenant_id, id)`, FK compuesta a `users`, `platform` incl. enums futuros `ios`/`macos` gated off en F0-F4.0, `hardware_attestation_tier` incl. `APPLE_APP_ATTEST`/`SECURE_ENCLAVE` + `crl_verification_status` con `CHECK` anti-combinación inválida, `push_provider` `unifiedpush_ntfy` / futuro `apns_blind`), `sessions` (TTL Refresh Token `30 d`, `tenant_id`, `auth_epoch`, FK compuesta a `devices`), `conversations`/`messages` (`PERSONAL`/`INTERNAL`/`CONFIDENTIAL`, `UNIQUE (tenant_id, user_id, id)`, `CHECK (updated_at >= created_at)`, FKs intra-tenant con `user_id` + `trg_conversations_before_delete` + **triggers monotónicos `trg_*_no_taint_downgrade`**, `CHECK (data_classification != 'CONFIDENTIAL' OR is_tainted = 1)` y `spillover_state` incluyendo `'ABORTED_CRASH'`), `user_profile_memories` (Capa 2, `CHECK (is_tainted = 0)`, FK compuesta con `user_id` a `conversations`), `documents`/`rag_chunks_meta` (**FK compuesta 6 columnas incluyendo `is_tainted`, metadatos de citación `page_number`/`section_path_enc`/`char_start`/`char_end`/`embedding_model_version` + `trg_rag_chunks_no_update` permitiendo upgrade monotónico en cascada + `trg_documents_no_classification_downgrade` + `trg_rag_chunks_after_delete`**)/`vec_rag_chunks`/`fts_rag_chunks`, `mcp_servers_registry` (Clase A `stdio_sandboxed` / Clase B `streamable_http_broker`), `user_context_rules`, `meeting_consent_records` (**`consent_mode`** *opt-in* explícito + `diarization_applied` + `participant_hmacs_json` + `owner_user_id_snapshot` **sin `ON DELETE CASCADE` ni FK a `tenants` de forma deliberada** para blindar retención legal de 3 años LOPDGDD Art. 78), `action_message_queue` (`wake_id UNIQUE`, `approved_by_device_id_snapshot`, `detected_language`, FK compuesta con `owner_user_id` a `conversations`, `is_tainted` + trigger monotónico, **`editable_fields_json '{}'`, `inquiry_response_enc`/`inquiry_response_sig_es256`/`inquiry_answered_at` [sin `'PROVIDE_DATA'` en `decision`]**, **`CHECK` `llm.escalate_cloud_byo`**, **`CHECK` estado<->decisión** y **columnas de lease `EXECUTING_L3` (`120 s` def.) + `UNKNOWN_EXTERNAL_OUTCOME` + estado terminal `'RECONCILED_NOT_EXECUTED'` + columnas `reconciled_*`**), `async_jobs_and_outbox` (incl. `'DEAD_LETTER'`), `vault_confidential_jobs` (incl. `'DEAD_LETTER'`), **`audit_epoch_seals` (`PRIMARY KEY (tenant_id, epoch_id)` monótono por tenant sin `AUTOINCREMENT` global, sentinela entero `0` en `last_purged_audit_id` y `'0'*64` en `last_purged_entry_mac` para `GENESIS`/`DR_RESTORE`/`KEY_ROTATION`**, sin FK a `tenants` por retención legal, `UNIQUE (tenant_id, prev_seal_hash)` anti-fork + triggers `BEFORE UPDATE/DELETE`), **`security_audit_logs`** (`epoch_id` explícito sin `DEFAULT 1`, FK compuesta a `audit_epoch_seals` + trigger `BEFORE UPDATE` prohibido y `BEFORE DELETE` solo tras sello `RETENTION_PURGE` con `OLD.retain_until <= sealed_at`), `l3_broker_credentials`, `rgpd_erasure_tombstones` (sin FK a `tenants` por retención legal) y `subject_links` (7 tablas). Toda consulta en `nuka-adapters-sqlcipher` exige **`ScopedUserCtx { tenant_id, owner_user_id }`** (`0` `DEFAULT 'owner_default'`) y `CHECK (data_classification != 'TERCEROS')`.
  2. **`nuka_ephemeral.db` (`0001_ephemeral_schema.sql` - 6 tablas + 2 virtuales, `PRAGMA user_version = 1`, `PRAGMA auto_vacuum = INCREMENTAL`, excluida de backups largos, `RPO = N/A volátil`; retención por defecto: `72 h` conversaciones/chunks, `48 h` acciones resueltas, `7 d` pendientes):** contiene `ephem_conversations` (`UNIQUE (tenant_id, user_id, id)`, `CHECK (updated_at >= created_at)`, `trg_ephem_conversations_before_delete`), `ephem_messages`, `ephem_documents`, `ephem_rag_chunks_meta` (**con metadatos de citación**), `ephem_vec_rag_chunks`, `ephem_fts_rag_chunks`, `ephem_action_message_queue` (`wake_id UNIQUE`, `approved_by_device_id_snapshot`, FK compuesta con `owner_user_id`, **`editable_fields_json '{}'`, `inquiry_response_*` [sin `'PROVIDE_DATA'` en `decision`]**, **`CHECK` estado<->decisión**, **columnas de lease `EXECUTING_L3` + `UNKNOWN_EXTERNAL_OUTCOME` + `'RECONCILED_NOT_EXECUTED'` + `reconciled_*`**, prohibición total de `llm.escalate_cloud_byo`) y `ephem_async_jobs` (`CHECK (job_category != 'MEETING_BATCH' OR consent_record_id IS NOT NULL)`, incl. `'DEAD_LETTER'`). Reservada **100 % a `TERCEROS`**, **0 Foreign Keys hacia `nuka_vault.db`** y `expires_at NOT NULL`. **Rotación `blind_index_key` sin paradoja Art. 17:** al rotar `blind_key_version`, las tablas con texto cifrado se re-indexan a `v_new`, mientras las claves históricas permanecen en `tenant_keys` como **`BLIND_INDEX_LOOKUP_ONLY` con `expires_at NOT NULL`** (solo consulta ARSOLP vía body TLS en RAM con `zeroize` inmediato, nunca escritura; advertencia de diccionario offline en Runbooks 2/5). **Rotación efímera (*forward secrecy*):** `rekey` *crash-safe copy-to-temp* cada 24 h con **cierre físico y reapertura de todas las conexiones lectoras** (borrando `-wal`/`-shm` huérfanos; ante crash en medio del rekey, el arranque destruye y recrea `nuka_ephemeral.db` limpio), más destrucción/recreación total cuando la purga deja la BD vacía o tras supresión Art. 17. **En Fase 4.0 B2B:** despliegue ***single-tenant* on-premise por PYME (`5-25 empleados`, `3-8` concurrentes)** manteniendo `tenant_id` en el DDL y salt HKDF por `tenant_id` (sin Pool LRU multi-empresa en RAM).
- **Migraciones de Esquema, Resiliencia Operativa, Heartbeat/Reaper, Backpressure e Integridad de Arranque:**
  - **Migraciones `user_version` (`0001 -> 0002`):** runner transaccional que verifica compatibilidad y *version skew* entre `vault` y `ephemeral` antes de abrir tráfico; ejecuta **backup previo atómico** (`Online Backup API` + `vault_header.json` + inventario de blobs `STREAM`) antes de aplicar cualquier migración DDL y aborta en *fail-closed* si detecta divergencia entre esquemas.
  - **Verificación de integridad al arranque:** además de recuperar filas `spillover_state = 'PENDING'` y **verificar la inexistencia de referencias huérfanas cross-DB (`ephem_async_jobs.consent_record_id` frente a `vault.meeting_consent_records`) tras DR**, el arranque comprueba la existencia y consistencia de triggers (`trg_*_rag_chunks_no_update`, `trg_*_rag_chunks_after_delete`, `trg_users_keep_last_owner_*`, `trg_security_audit_logs_*`, `trg_audit_epoch_seals_*`) y tablas virtuales FTS5 mediante la sintaxis exacta **`INSERT INTO fts_rag_chunks(fts_rag_chunks) VALUES('integrity-check');`** (y su homólogo `ephem_fts_rag_chunks`), regenerando cualquier índice roto antes de servir peticiones.
  - **Contrato heartbeat / reaper de renovación de leases (3 colas asíncronas):** los workers que ejecutan jobs en `async_jobs_and_outbox`, `vault_confidential_jobs` y `ephem_async_jobs` (incluyendo **reuniones de hasta 2 h y OCR de hasta 600 s**) renuevan periódicamente `locked_until` mediante heartbeat cada `T_lease / 3` (ej. cada 30 s con lease inicial de 90 s). Un *reaper* determinista en `nuka-server` reclama únicamente filas `RUNNING` con `locked_until < now_utc` aplicando *backoff* exponencial (`30 s / 120 s / 600 s`) en `next_retry_at` hasta `max_attempts = 3`; al agotarse `max_attempts`, transiciona el job al estado terminal **`'DEAD_LETTER'`** y emite alerta `ntfy` al administrador, garantizando idempotencia por `UNIQUE (tenant_id, idempotency_key)`.
  - **Backpressure acotado y *circuit breakers*:** los canales `mpsc` del actor escritor y los buffers WSS tienen cota fija (rechazo rápido `HTTP 429`/`503` o backpressure en streaming PTT sin crecimiento ilimitado de RAM). Cada adaptador externo (`llama-server`, `nuka-gpu-gateway`, los 3 workers Python, `nuka-tts-worker`, CalDAV/SearXNG/HA/`tier:cloud_byo`) opera tras un *circuit breaker* propio (estados `closed -> open -> half-open` con timeouts explícitos y sonda periódica).
  - **Higiene de proceso, memoria bloqueada, crash-dumps, observabilidad y `systemd-pcrlock`:** `nuka-server` y todos los workers (100 % Linux LTS / WSL2) fijan **`RLIMIT_CORE = 0`**, aplican **`mlock`** (`LimitMEMLOCK=64M` en `nuka-server.service`) a claves maestras/DEKs/buffers de payload descifrado (exigiendo cifrado de swap LUKS2 en `prod-hub-linux` y swap efímero `/dev/urandom` vía `crypttab` en `prod-worker-gpu`) y prohíben archivos temporales planos en `/tmp`. La observabilidad estructurada usa **`RedactingJsonLayer` + wrapper `Redacted<T>`** (0 PII en logs operativos, retenidos máximo **30 días o 500 MB** con rotación automática), **`GET /metrics` (OpenMetrics en `127.0.0.1:8445`)** y **`otel` opcional en F4.0**. En `prod-hub-linux` y `prod-worker-gpu` (`Ubuntu Server 26.04 LTS`), `systemd-creds --with-key=tpm2` sella la clave con **`systemd-pcrlock` + integración `fwupd`** y procedimiento de recuperación offline documentado (BIP-39 / `BOOT_UNLOCK_MODE=REMOTE_ES256` en `:8446`).
- **Protocolo Atómico Fail-Closed de *Taint Spillover* (`spillover_state`), Crash Recovery, Congelación `CONFIDENTIAL` y *Fork Clean Context*:**
  1. Si una conversación en `vault` (`conv_vlt_*`) incorpora datos `TERCEROS`: commit **primero en `nuka_vault.db`** poniendo `conversations.is_tainted = 1`, **congelando** `title_enc` y `compacted_summary_enc`, e insertando marcador técnico sin PII (`role = 'system_marker'`, `is_tainted = 1`, **`spillover_state = 'PENDING'`**). A continuación, `UPSERT` en `ephem_conversations` + `INSERT` en `ephem_messages`, y actualización en `vault` a **`spillover_state = 'COMMITTED'`**. **Recuperación ante crash:** si el proceso cae entre el commit en `vault` y el commit en `ephemeral`, el arranque detecta filas en `spillover_state = 'PENDING'`, verifica ausencia en `ephemeral`, actualiza a **`'ABORTED_CRASH'`** (o `'COMMITTED'` si ya existía en `ephemeral`) **preservando `is_tainted = 1`** y emite un aviso UI de tramo externo incompleto (nunca desbloquea el taint ni reabre la conversación en limpio). En Flutter, el hilo partido muestra cronológicamente `vault.messages` hasta `system_marker` + `ephem_messages`; si `ephemeral` expiró por TTL, muestra aviso limpio *"Tramo externo purgado por retención RGPD"* y botón destacado **"Fork Clean Context"**.
  2. Si una conversación en `vault` recupera un chunk o procesa datos **`CONFIDENTIAL`**: permanece en `nuka_vault.db` marcando `conversations.is_tainted = 1`, **congelando igualmente `title_enc` y `compacted_summary_enc`**, y derivando cualquier trabajo diferido exclusivamente a **`vault_confidential_jobs`**. *(Nota DDL: `CHECK (data_classification != 'CONFIDENTIAL' OR is_tainted = 1)` en `conversations`, `messages`, `documents`, `rag_chunks_meta`, `action_message_queue` y `vault_confidential_jobs` es una congelación *fail-closed* deliberada a nivel de motor SQL.)*
  3. Al pulsar **"Fork Clean Context"**, nace una nueva conversación limpia `conv_vlt_*` en `nuka_vault.db` (`is_tainted = 0`) con `parent_conversation_id` solo visual y **0 mensajes / 0 resumen heredados**.
- **Supervivencia de *Tombstones* Art. 17, Anti-Truncamiento `NUKT` (Big-Endian), DEK SQLCipher Determinista, `REENCRYPT_ALL` Reanudable y Purga Forense Atómica de `FTS5` + `vec0` (`vec_int8`):**
  - `tombstones_ledger.enc` (formato binario `NUKT` **big-endian**: cabecera `magic("NUKT") || ver(u16_be=1) || tenant_id_len(u32_be) || tenant_id`; registros *append-only* de tamaño prefijado donde cada registro genera un **nonce CSPRNG propio de 12 bytes** cifrado en AES-256-GCM con **`app_aead_kek` [desacoplada de `sqlcipher_key_epoch`]** e incluyendo `blind_key_version(u32_be)` + `record_seq(u64_be)` + `prev_record_sha256(32B)` en el `AAD = "nuka-tombstones-v1\0" || lp(tenant_id) || u64_be(record_seq) || prev_record_sha256`, evitando cualquier reutilización de nonce) reside fuera del directorio de snapshots, con **copia cifrada secundaria offline en el Recovery Kit** y **espejo opaco cifrado en Flutter** (el cliente móvil custodia únicamente el blob cifrado + manifiesto firmado por `server_ed25519_audit` dentro de Keystore/DPAPI, **nunca** posee `app_aead_kek`, y puede re-subirlo vía `POST /api/v1/rgpd/tombstones/restore` durante una restauración BIP-39 DR). **Verificación anti-truncamiento:** el manifiesto firmado por `server_ed25519_audit` fija `(record_count, head_hash)` y el arranque/DR rechaza en *fail-closed* cualquier archivo cuyo recuento o cadena no alcance el último watermark conocido.
  - **Derivación determinista `sqlcipher_dek`, `vault_header.json` y flujo `REENCRYPT_ALL` (Runbook 2):** La clave de página de SQLCipher se deriva deterministamente mediante **`sqlcipher_dek = HKDF-SHA256(sqlcipher_vault_kek, salt = tenant_salt, info = "nuka-sqlcipher-dek-v1\0" || u32_be(sqlcipher_key_epoch))`**. El archivo `vault_header.json` (versión `1`, `tenant_id`, `sqlcipher_key_epoch`, `auth_epoch`, `audit_key_epoch`, `blind_key_version`, `wrapped_sqlcipher_key_b64` cifrada con `sqlcipher_vault_kek` en AES-256-GCM con **`AAD = "nuka-vault-hdr-v1\0" || u32_be(len(tenant_id)) || tenant_id || u32_be(sqlcipher_key_epoch) || u32_be(auth_epoch) || u32_be(audit_key_epoch) || u32_be(blind_key_version)`** - impidiendo ataques de *downgrade* de épocas en disco -, `updated_at`) se empaqueta **atómicamente** junto a cada snapshot `Online Backup API` de `nuka_vault.db` y los blobs `STREAM` referenciados en backups **`restic` (`14 días` personal / `30 días` B2B + replay tombstones, sin WORM indefinido)**. *(DR sin `vault_header.json`: partiendo de la semilla BIP-39 normalizada NFKD y `tenant_id`/passphrase opcional del Recovery Kit, **`nuka-server admin restore-dr --max-epoch <N>`** sondea deterministamente **`sqlcipher_key_epoch = 1..max_epoch` (`128` por defecto, hasta `4096`)** y reconstruye un `vault_header.json` válido. Ante compromiso de BIP-39, el protocolo **`REENCRYPT_ALL`** (`nuka-server admin reencrypt {start|resume}`) ejecuta de forma síncrona y reanudable con *checkpointing* transaccional: nueva semilla BIP-39 -> `rekey` copy-to-temp -> re-cifrado por lotes de todas las columnas `*_enc` -> re-cifrado atómico en directorio temporal de blobs `STREAM` verificando espacio libre previo **`>= 1,25x vault + 2x max_blob + 512 MiB`** antes del swap -> reconstrucción `vec0`/`FTS5` -> recreación incondicional de `nuka_ephemeral.db` -> sello `KEY_ROTATION`. **Advertencia Runbooks 2/5:** la rotación protege datos y snapshots futuros, pero no deshace copias offline previas a la fuga ni el riesgo de diccionario offline sobre claves históricas `BLIND_INDEX_LOOKUP_ONLY`.)*
  - **Protocolo atómico de reconstrucción forense `vec0` (`vec_int8`) + anclaje `rowid` FTS5:** `fts_rag_chunks.tokens` y `vec_rag_chunks` están protegidos a nivel de página por SQLCipher (la rotación criptográfica completa en tablas virtuales requiere ejecutar `PRAGMA rekey`, no solo rotar `tenant_keys.key_version`). Toda inserción en `fts_rag_chunks` / `ephem_fts_rag_chunks` **debe fijar explícitamente `rowid = rag_chunks_meta.rowid_id`** (verificado en los tests de persistencia y auditoría de arranque) para que `trg_*_rag_chunks_after_delete` purgue la fila exacta. Como `DELETE` en `sqlite-vec` solo limpia un bitmap en `_vector_chunks`, toda purga Art. 17 en `vault` o purga masiva en `ephemeral` pausa lectores y ejecuta dentro de una única transacción `BEGIN IMMEDIATE`: (1) **`DROP TRIGGER trg_*_rag_chunks_after_delete`**, (2) crear tabla sombra `vec0` y copiar vectores vigentes usando explícitamente **`INSERT INTO ..._tmp(rowid_id, tenant_id, namespace, owner_user_id, embedding) SELECT rowid_id, tenant_id, namespace, owner_user_id, vec_int8(embedding) FROM ...`**, (3) **`DROP TABLE vec_rag_chunks`** (o `ephem_vec_rag_chunks`), (4) **`ALTER TABLE ..._tmp RENAME TO vec_rag_chunks`** (soportado por `xRename` de `sqlite-vec`), (5) **`CREATE TRIGGER trg_*_rag_chunks_after_delete`**, seguido de `PRAGMA wal_checkpoint(TRUNCATE)` (con lectores drenados, verificando `busy == 0`) y `PRAGMA incremental_vacuum(200)`.
- **Presupuesto cerrado de caché SQLCipher (`70,3 MiB <= 72 MiB`), `sqlite3_soft_heap_limit64 >= 96 MiB`, `rekey` Crash-Safe *Copy-to-Temp* con Sonda `{epoch, epoch+1}`, Actor Escritor `mpsc` 2 Colas y Despliegue Single-Tenant B2B (F4.0):**
  - En F0-F3 y en **F4.0 B2B *single-tenant* on-premise por PYME (`5-25 empleados`, `3-8` concurrentes)**: actor escritor único acotado (`mpsc` con backpressure) sobre `vault` (`vault_writer`, `cache_size = -8000`, 8.000 KiB = 7,81 MiB, **`PRAGMA synchronous = FULL`**) y `ephemeral` (`cache_size = -16000`, 15,63 MiB, **`PRAGMA synchronous = NORMAL`**) estructurado en **2 colas priorizadas** (`high_priority`: chat, auth, L3, auditoría `BEGIN IMMEDIATE`; `low_priority`: ingestas RAG en lotes `<= 50` chunks/tx con *yield* cooperativo para evitar inanición interactiva), más **2 conexiones lectoras dedicadas en `vault`**: **`vault_interactive_reader` (`cache_size = -8000`, 7,81 MiB)** y **`vault_rag_reader` (`cache_size = -40000`, 39,06 MiB)** (suma exacta **`72.000 KiB = 70,3 MiB <= 72 MiB`**), **`sqlite3_soft_heap_limit64(96 MiB)`** por proceso (`96 * 1024 * 1024` bytes, dando margen limpio sobre los `70,3 MiB` de caché + `temp_store = MEMORY` sin provocar desalojos/thrashing; el objetivo **`nuka-server <= 192 MiB RSS` en reposo** se mantiene mediante `PRAGMA shrink_memory` tras 10 min de inactividad). Un **coordinador de barrera (`RwLock`)** aplica dos niveles: (a) **pausa y drenado de lectores** para `Online Backup API` (capturando `nuka_vault.db`, `vault_header.json` y lista de blobs `STREAM` bajo la misma barrera de escritores para `restic`) y `PRAGMA wal_checkpoint(TRUNCATE)`; y (b) **rotación *crash-safe* `copy-to-temp` en `rekey`:** cierra físicamente (`drop`) todas las conexiones lectoras, ejecuta `PRAGMA wal_checkpoint(TRUNCATE)`, crea `*.rekey.tmp` aplicando explícitamente **`PRAGMA cipher_page_size = 16384`** y la nueva `sqlcipher_dek` (`epoch + 1`), ejecuta **`PRAGMA integrity_check`** y `fsync` sobre `*.rekey.tmp` y `vault_header.json.tmp`, **elimina archivos `-wal`/`-shm` huérfanos de la BD anterior**, realiza **swap atómico (`rename`) de `nuka_vault.db` seguido de `vault_header.json` + `fsync` de directorio**, sobrescribe/borra la copia previa y reinstancia el pool. **Recuperación ante corte entre los dos `rename()`:** el arranque normal sondea `epoch = vault_header.sqlcipher_key_epoch` y, si devuelve `SQLITE_NOTADB`, prueba automáticamente `epoch + 1`; si abre y pasa `integrity_check`, repara atómicamente `vault_header.json` antes de abrir tráfico.
  - **Nota de escala vectorial y aislamiento en F4.0 B2B (*single-tenant* PYME):** se **elimina el Pool LRU multi-empresa en RAM** (conservando `tenant_id` en el DDL para futura evolución sin migración destructiva). En **`vec_rag_chunks` y `ephem_vec_rag_chunks`**, se mantienen `tenant_id` y `namespace` como `PARTITION KEY` y **`owner_user_id TEXT` como filtro obligatorio de metadatos bajo `ScopedUserCtx`** (*Spike Día 1 evalúa añadir una 3.ª `PARTITION KEY` si la versión fijada de `sqlite-vec` lo soporta*). Si una instalación PYME requiere mayor recall KNN concurrente, puede activar opcionalmente **`Qdrant + LUKS`** (`loopback_qdrant`).
- **Timestamps deterministas:** Todas las columnas `*_at` / `timestamp` almacenan **ISO-8601 UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SS.sssZ`)** inyectado desde Rust mediante `trait Clock` (nunca `CURRENT_TIMESTAMP`, `datetime('now')`, `date('now')`, `time('now')`, `strftime(...,'now')`, `julianday('now')` ni `unixepoch()`).
- **Orden estricto de PRAGMAs en `after_connect` y configuración FTS5:**

```sql
-- 1. SIEMPRE PRIMERO: clave cruda hex de 256 bits (desenvuelta desde vault_header.json en vault; CSPRNG en ephemeral)
PRAGMA key = "x'<64_hex_chars>'";
PRAGMA cipher_page_size = 16384;
-- Solo en creacion inicial antes de la primera tabla (y en *.rekey.tmp antes de exportar):
PRAGMA auto_vacuum = INCREMENTAL;
PRAGMA user_version = 1;
-- En cada conexion:
PRAGMA journal_mode = WAL;
PRAGMA temp_store = MEMORY;
-- Condicional por BD: FULL en nuka_vault.db (auditoria/nonce/taint durables); NORMAL en nuka_ephemeral.db:
PRAGMA synchronous = FULL;      -- Usar 'NORMAL' exclusivamente al abrir nuka_ephemeral.db
PRAGMA foreign_keys = ON;
PRAGMA recursive_triggers = ON;
PRAGMA secure_delete = ON;
PRAGMA busy_timeout = 5000;
-- Ademas via FFI en cada proceso Rust: sqlite3_soft_heap_limit64(100663296); -- 96 MiB (single-tenant; reposo <= 192 MiB RSS)
-- Cache ajustada por rol (total exacto 72.000 KiB = 70,3 MiB <= 72 MiB):
-- -8000 (vault_writer), -8000 (vault_interactive_reader), -40000 (vault_rag_reader), -16000 (ephemeral)
PRAGMA cache_size = -8000;
```

Tras crear cada tabla virtual FTS5 (`fts_rag_chunks` y `ephem_fts_rag_chunks`, con `tokenize = 'unicode61 remove_diacritics 2'`) se ejecuta obligatoriamente:

```sql
INSERT INTO fts_rag_chunks(fts_rag_chunks, rank) VALUES('secure-delete', 1);
-- Y tras cada ciclo de purga RGPD o mantenimiento periodico (vault y ephemeral, pausando lectores):
PRAGMA wal_checkpoint(TRUNCATE);
PRAGMA incremental_vacuum(200);
```

## 5.2 Esquema A: `0001_vault_schema.sql` (`nuka_vault.db` - 21 Tablas + 2 Virtuales)

Todas las columnas `*_enc` almacenan `nonce(12B) || ciphertext || tag(16B)` en **AES-256-GCM** usando la DEK correspondiente a la columna **`key_version`** de la propia fila (excepción explícita: **`tenant_keys.wrapped_dek_enc` se cifra con `app_aead_kek`**, NO auto-envuelta, usando **`AAD = "nuka-dek-wrap-v1\0" || u32_be(len(tenant_id)) || tenant_id || u32_be(key_version) || u32_be(len(key_purpose)) || key_purpose`**) y **`AAD` length-prefixed en big-endian**:
`AAD = "nuka-aad-v1\0" || u32_be(len(tenant_id)) || tenant_id || u32_be(len(table)) || table || u32_be(len(row_id)) || row_id || u32_be(len(column)) || column || u32_be(key_version)` (en `rag_chunks_meta` / `ephem_rag_chunks_meta`, `row_id` es siempre `chunk_id`). Los blobs cifrados en disco (`blob_path_enc`) emplean el formato AEAD chunked **`STREAM` big-endian**: cabecera **`magic("NUKB") || ver(u16_be=1) || key_version(u32_be) || blob_id(16B CSPRNG) || nonce_prefix(4B CSPRNG) || chunk_size(u32_be=65536)`**, derivando una **subclave AES-256 única por blob `blob_key = HKDF-SHA256(DEK, salt = blob_id_16B, info = "nuka-stream-blob-v1\0" || u32_be(len(tenant_id)) || tenant_id || u32_be(key_version))`** (`L = 32 B`) y el nonce de 12 B de cada bloque **`nonce = nonce_prefix(4B) || u64_be(chunk_index)`** (`0` riesgo matemático de colisión AES-GCM por cumpleaños incluso tras millones de blobs) autenticando en **`AAD` la cabecera completa (`magic || ver || key_version || blob_id || nonce_prefix || chunk_size`) más `chunk_index(u64_be)` e `is_final(u8)`**.

```sql
PRAGMA auto_vacuum = INCREMENTAL;
PRAGMA user_version = 1;

-- 1. Inquilinos (active_key_version para nuevas escrituras; key_version cifra display_name_enc; epocas criptograficas + flags legales/CRL)
CREATE TABLE tenants (
    id TEXT PRIMARY KEY,
    display_name_enc BLOB NOT NULL,
    default_language TEXT NOT NULL DEFAULT 'es' CHECK (length(default_language) = 2 AND default_language GLOB '[a-z][a-z]'),
    diarization_enabled INTEGER NOT NULL DEFAULT 0 CHECK (diarization_enabled IN (0,1)),
    crl_max_age_days INTEGER NOT NULL DEFAULT 30 CHECK (crl_max_age_days BETWEEN 1 AND 180),
    crl_policy_sig_es256 BLOB,
    active_key_version INTEGER NOT NULL DEFAULT 1,
    auth_epoch INTEGER NOT NULL DEFAULT 1,
    audit_key_epoch INTEGER NOT NULL DEFAULT 1,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    key_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    CHECK (crl_max_age_days <= 30 OR crl_policy_sig_es256 IS NOT NULL)
);

-- 2. Usuarios y Roles RBAC (Fase 4.0 B2B; multi-OWNER: min 1, rec 2; UNIQUE (tenant_id, id) habilita FKs compuestas anti-cross-tenant)
CREATE TABLE users (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    username_hmac TEXT NOT NULL,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    display_name_enc BLOB NOT NULL,
    role TEXT NOT NULL DEFAULT 'OWNER' CHECK (role IN ('OWNER','ADMIN','MEMBER','AUDITOR')),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),
    key_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, username_hmac, blind_key_version)
);

-- Impide degradar, desactivar o eliminar al ultimo OWNER activo de un inquilino existente
CREATE TRIGGER trg_users_keep_last_owner_update
BEFORE UPDATE ON users
WHEN OLD.role = 'OWNER' AND OLD.active = 1
  AND (NEW.role != 'OWNER' OR NEW.active = 0)
  AND (
      SELECT COUNT(*) FROM users
      WHERE tenant_id = OLD.tenant_id AND role = 'OWNER' AND active = 1 AND id != OLD.id
  ) = 0
BEGIN
    SELECT RAISE(ABORT, 'users_must_keep_at_least_one_active_owner');
END;

CREATE TRIGGER trg_users_keep_last_owner_delete
BEFORE DELETE ON users
WHEN OLD.role = 'OWNER' AND OLD.active = 1
  AND EXISTS (SELECT 1 FROM tenants WHERE id = OLD.tenant_id)
  AND (
      SELECT COUNT(*) FROM users
      WHERE tenant_id = OLD.tenant_id AND role = 'OWNER' AND active = 1 AND id != OLD.id
  ) = 0
BEGIN
    SELECT RAISE(ABORT, 'users_must_keep_at_least_one_active_owner');
END;

-- 3. Rotacion de Claves por Inquilino (wrapped_dek_enc cifrada con app_aead_kek + AAD "nuka-dek-wrap-v1\0"; LOOKUP_ONLY exige expires_at)
CREATE TABLE tenant_keys (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    key_version INTEGER NOT NULL,
    key_purpose TEXT NOT NULL DEFAULT 'AEAD_DEK'
        CHECK (key_purpose IN ('AEAD_DEK','BLIND_INDEX_ACTIVE','BLIND_INDEX_LOOKUP_ONLY')),
    wrapped_dek_enc BLOB NOT NULL,               -- Cifrada con app_aead_kek (AAD "nuka-dek-wrap-v1\0" || lp(tenant_id) || u32_be(key_version) || lp(key_purpose)), NO auto-envuelta
    kdf_params_json TEXT NOT NULL CHECK (json_valid(kdf_params_json)),
    expires_at TEXT,
    created_at TEXT NOT NULL,
    retired_at TEXT,
    CHECK (key_purpose != 'BLIND_INDEX_LOOKUP_ONLY' OR expires_at IS NOT NULL),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    PRIMARY KEY (tenant_id, key_version, key_purpose)
);

-- 4. Dispositivos Emparejados (ES256 DER low-S Hardware + QR PoP + SAS + OTA CRL; pairing_state; enums Apple futuros gated off en F0-F4.0)
CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    device_name_enc BLOB NOT NULL,
    platform TEXT NOT NULL CHECK (platform IN ('android','windows','linux','wyoming','ios','macos')),
    pairing_state TEXT NOT NULL DEFAULT 'PENDING_SAS_CONFIRMATION'
        CHECK (pairing_state IN ('PENDING_SAS_CONFIRMATION','ACTIVE','REVOKED')),
    signing_alg TEXT NOT NULL DEFAULT 'ES256_DER_LOW_S' CHECK (signing_alg IN ('ES256_DER_LOW_S','NONE_LAN_SATELLITE')),
    device_pubkey_spki BLOB,
    hardware_attestation_tier TEXT NOT NULL DEFAULT 'SOFTWARE_AUDIT'
        CHECK (hardware_attestation_tier IN ('STRONGBOX','TEE','TPM2','APPLE_APP_ATTEST','SECURE_ENCLAVE','SOFTWARE_AUDIT')),
    crl_verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED_OFFLINE'
        CHECK (crl_verification_status IN ('VERIFIED_OFFLINE_CRL','UNVERIFIED_OFFLINE','REVOKED')),
    host_spki_confirmed INTEGER NOT NULL DEFAULT 0 CHECK (host_spki_confirmed IN (0,1)),
    push_provider TEXT CHECK (push_provider IS NULL OR push_provider IN ('unifiedpush_ntfy','apns_blind')),
    push_endpoint_enc BLOB,
    key_version INTEGER NOT NULL DEFAULT 1,
    last_seen_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, id),
    CHECK ((platform = 'wyoming' AND signing_alg = 'NONE_LAN_SATELLITE' AND hardware_attestation_tier = 'SOFTWARE_AUDIT')
        OR (platform != 'wyoming' AND signing_alg = 'ES256_DER_LOW_S' AND device_pubkey_spki IS NOT NULL)),
    CHECK (hardware_attestation_tier != 'SOFTWARE_AUDIT' OR crl_verification_status != 'VERIFIED_OFFLINE_CRL'),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

-- 5. Sesiones y Refresh Tokens (Rotacion por nueva fila conservando previas; ligada a tenant_id y auth_epoch)
CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    auth_epoch INTEGER NOT NULL DEFAULT 1,
    token_family_id TEXT NOT NULL,
    refresh_token_hash BLOB NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    rotated_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL,
    CHECK (expires_at > created_at),
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices(tenant_id, id) ON DELETE CASCADE
);

-- 6. Conversaciones Propias (PERSONAL/INTERNAL/CONFIDENTIAL; TERCEROS va a ephemeral; CONFIDENTIAL => is_tainted=1; taint monotonico)
CREATE TABLE conversations (
    id TEXT PRIMARY KEY,                         -- Prefijo 'conv_vlt_*'
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    parent_conversation_id TEXT,
    data_classification TEXT NOT NULL DEFAULT 'PERSONAL'
        CHECK (data_classification IN ('PERSONAL','INTERNAL','CONFIDENTIAL')),
    title_enc BLOB,
    language TEXT NOT NULL DEFAULT 'es' CHECK (length(language) = 2 AND language GLOB '[a-z][a-z]'),
    compacted_summary_enc BLOB,
    is_tainted INTEGER NOT NULL DEFAULT 0 CHECK (is_tainted IN (0,1)),
    key_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, user_id, id),
    CHECK (updated_at >= created_at),
    CHECK (data_classification != 'CONFIDENTIAL' OR is_tainted = 1),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, user_id, parent_conversation_id) REFERENCES conversations(tenant_id, user_id, id) ON DELETE NO ACTION
);

CREATE TRIGGER trg_conversations_no_taint_downgrade
BEFORE UPDATE ON conversations
WHEN OLD.is_tainted = 1 AND NEW.is_tainted = 0
BEGIN
    SELECT RAISE(ABORT, 'conversations_taint_monotonic_no_downgrade');
END;

-- 7. Mensajes Propios (FK compuesta anti-cross-tenant; CONFIDENTIAL => is_tainted=1; spillover_state exige system_marker + tainted)
CREATE TABLE messages (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    conversation_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user','assistant','tool','system_marker')),
    spillover_state TEXT CHECK (spillover_state IS NULL OR spillover_state IN ('PENDING','COMMITTED','ABORTED_CRASH')),
    data_classification TEXT NOT NULL DEFAULT 'PERSONAL'
        CHECK (data_classification IN ('PERSONAL','INTERNAL','CONFIDENTIAL')),
    is_tainted INTEGER NOT NULL DEFAULT 0 CHECK (is_tainted IN (0,1)),
    key_version INTEGER NOT NULL DEFAULT 1,
    content_enc BLOB NOT NULL,
    model_used TEXT,
    created_at TEXT NOT NULL,
    CHECK (data_classification != 'CONFIDENTIAL' OR is_tainted = 1),
    CHECK (data_classification = 'CONFIDENTIAL' OR is_tainted = 0 OR role = 'system_marker'),
    CHECK (spillover_state IS NULL OR (role = 'system_marker' AND is_tainted = 1)),
    FOREIGN KEY (tenant_id, conversation_id) REFERENCES conversations(tenant_id, id) ON DELETE CASCADE
);

CREATE TRIGGER trg_messages_no_taint_downgrade
BEFORE UPDATE ON messages
WHEN OLD.is_tainted = 1 AND NEW.is_tainted = 0
BEGIN
    SELECT RAISE(ABORT, 'messages_taint_monotonic_no_downgrade');
END;

-- 8. Memoria Personal Selectiva con Cuarentena Estricta (Capa 2 - 0 % TAINTED, sin REAL, FK intra-usuario)
CREATE TABLE user_profile_memories (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    category TEXT NOT NULL CHECK (category IN ('preference','routine','contact','project','style')),
    data_classification TEXT NOT NULL DEFAULT 'PERSONAL'
        CHECK (data_classification IN ('PERSONAL','INTERNAL')),
    is_tainted INTEGER NOT NULL DEFAULT 0 CHECK (is_tainted = 0),
    key_version INTEGER NOT NULL DEFAULT 1,
    fact_summary_enc BLOB NOT NULL,
    confidence_bps INTEGER NOT NULL DEFAULT 8500 CHECK (confidence_bps BETWEEN 0 AND 10000),
    source_conversation_id TEXT,
    user_verified INTEGER NOT NULL DEFAULT 0 CHECK (user_verified IN (0,1)),
    updated_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, user_id, source_conversation_id) REFERENCES conversations(tenant_id, user_id, id) ON DELETE NO ACTION
);

-- 9. Inventario de Documentos Propios (namespaces 'personal'/'trabajo'; UNIQUE 6-col evita downgrade de clasificacion o taint en chunks)
CREATE TABLE documents (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    namespace TEXT NOT NULL CHECK (namespace IN ('personal','trabajo')),
    data_classification TEXT NOT NULL CHECK (data_classification IN ('PERSONAL','INTERNAL','CONFIDENTIAL')),
    is_tainted INTEGER NOT NULL DEFAULT 0 CHECK (is_tainted IN (0,1)),
    key_version INTEGER NOT NULL DEFAULT 1,
    source_module TEXT NOT NULL,
    subject_hmac TEXT,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    filename_enc BLOB NOT NULL,
    blob_path_enc BLOB,
    sha256_hash TEXT NOT NULL,
    expires_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, id, owner_user_id, namespace, data_classification, is_tainted),
    CHECK (data_classification != 'CONFIDENTIAL' OR is_tainted = 1),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    FOREIGN KEY (tenant_id, owner_user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

CREATE TRIGGER trg_documents_no_taint_downgrade
BEFORE UPDATE ON documents
WHEN OLD.is_tainted = 1 AND NEW.is_tainted = 0
BEGIN
    SELECT RAISE(ABORT, 'documents_taint_monotonic_no_downgrade');
END;

CREATE TRIGGER trg_documents_no_classification_downgrade
BEFORE UPDATE ON documents
WHEN (OLD.data_classification = 'CONFIDENTIAL' AND NEW.data_classification != 'CONFIDENTIAL')
  OR (OLD.data_classification = 'INTERNAL' AND NEW.data_classification = 'PERSONAL')
BEGIN
    SELECT RAISE(ABORT, 'documents_classification_no_downgrade');
END;

-- 10. Fragmentos RAG Propios + Tablas Virtuales Cifradas (FK compuesta 6-col incluyendo is_tainted + metadatos de citacion)
CREATE TABLE rag_chunks_meta (
    rowid_id INTEGER PRIMARY KEY AUTOINCREMENT,
    chunk_id TEXT NOT NULL UNIQUE,
    document_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    namespace TEXT NOT NULL CHECK (namespace IN ('personal','trabajo')),
    data_classification TEXT NOT NULL CHECK (data_classification IN ('PERSONAL','INTERNAL','CONFIDENTIAL')),
    is_tainted INTEGER NOT NULL DEFAULT 0 CHECK (is_tainted IN (0,1)),
    key_version INTEGER NOT NULL DEFAULT 1,
    chunk_index INTEGER NOT NULL,
    page_number INTEGER,
    section_path_enc BLOB,
    char_start INTEGER,
    char_end INTEGER,
    content_enc BLOB NOT NULL,
    embedding_model TEXT NOT NULL DEFAULT 'qwen3-embedding-0.6b-mrl768-int8',
    embedding_model_version TEXT NOT NULL DEFAULT 'v1',
    expires_at TEXT,
    created_at TEXT NOT NULL,
    CHECK (data_classification != 'CONFIDENTIAL' OR is_tainted = 1),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    FOREIGN KEY (tenant_id, document_id, owner_user_id, namespace, data_classification, is_tainted)
        REFERENCES documents(tenant_id, id, owner_user_id, namespace, data_classification, is_tainted)
        ON DELETE CASCADE ON UPDATE CASCADE
);

-- PARTITION KEY en tenant_id y namespace; owner_user_id es filtro obligatorio via ScopedUserCtx (Spike Dia 1 evalua 3a PARTITION KEY en sqlite-vec)
CREATE VIRTUAL TABLE vec_rag_chunks USING vec0(
    rowid_id INTEGER PRIMARY KEY,
    tenant_id TEXT PARTITION KEY,
    namespace TEXT PARTITION KEY,
    owner_user_id TEXT,
    embedding INT8[768] DISTANCE_METRIC=cosine
);

CREATE VIRTUAL TABLE fts_rag_chunks USING fts5(
    chunk_id UNINDEXED,
    tenant_id UNINDEXED,
    owner_user_id UNINDEXED,
    namespace UNINDEXED,
    tokens,
    tokenize = 'unicode61 remove_diacritics 2'
);
INSERT INTO fts_rag_chunks(fts_rag_chunks, rank) VALUES('secure-delete', 1);

-- Permite unicamente la cascada monotonica de is_tainted (0->1) y/o ascenso de data_classification desde documents; bloquea cualquier otra mutacion o downgrade
CREATE TRIGGER trg_rag_chunks_no_update
BEFORE UPDATE ON rag_chunks_meta
WHEN NOT (
    (
        (OLD.is_tainted = 0 AND NEW.is_tainted = 1)
        OR (OLD.is_tainted = NEW.is_tainted)
    )
    AND (
        (OLD.data_classification = NEW.data_classification)
        OR (OLD.data_classification = 'PERSONAL' AND NEW.data_classification IN ('INTERNAL','CONFIDENTIAL'))
        OR (OLD.data_classification = 'INTERNAL' AND NEW.data_classification = 'CONFIDENTIAL')
    )
    AND (OLD.is_tainted != NEW.is_tainted OR OLD.data_classification != NEW.data_classification)
    AND OLD.rowid_id = NEW.rowid_id AND OLD.chunk_id = NEW.chunk_id
    AND OLD.document_id = NEW.document_id AND OLD.tenant_id = NEW.tenant_id
    AND OLD.owner_user_id = NEW.owner_user_id AND OLD.namespace = NEW.namespace
    AND OLD.key_version = NEW.key_version
    AND OLD.chunk_index = NEW.chunk_index
    AND COALESCE(OLD.page_number, -1) = COALESCE(NEW.page_number, -1)
    AND COALESCE(OLD.section_path_enc, X'') = COALESCE(NEW.section_path_enc, X'')
    AND COALESCE(OLD.char_start, -1) = COALESCE(NEW.char_start, -1)
    AND COALESCE(OLD.char_end, -1) = COALESCE(NEW.char_end, -1)
    AND OLD.content_enc = NEW.content_enc
    AND OLD.embedding_model = NEW.embedding_model
    AND OLD.embedding_model_version = NEW.embedding_model_version
    AND COALESCE(OLD.expires_at, '') = COALESCE(NEW.expires_at, '')
    AND OLD.created_at = NEW.created_at
)
BEGIN
    SELECT RAISE(ABORT, 'rag_chunks_meta_immutable_use_delete_insert');
END;

CREATE TRIGGER trg_rag_chunks_after_delete
AFTER DELETE ON rag_chunks_meta
BEGIN
    DELETE FROM vec_rag_chunks WHERE rowid_id = OLD.rowid_id;
    DELETE FROM fts_rag_chunks WHERE rowid = OLD.rowid_id;
END;

-- 11. Registro de Packs MCP Dual (ADR-010: Clase A stdio_sandboxed sin red + Clase B streamable_http_broker mediado por Rust SafeHttpClient)
CREATE TABLE mcp_servers_registry (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    pack_name TEXT NOT NULL,
    capability_type TEXT NOT NULL,
    semver TEXT NOT NULL,
    transport TEXT NOT NULL CHECK (transport IN ('stdio_sandboxed','streamable_http_broker')),
    endpoint_or_cmd_enc BLOB NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    server_capabilities_sha256 TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    sandbox_profile_json TEXT NOT NULL CHECK (json_valid(sandbox_profile_json)),
    tools_policy_json TEXT NOT NULL CHECK (json_valid(tools_policy_json)),
    key_version INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    updated_at TEXT NOT NULL
);

-- 12. Reglas de Contexto, Politicas de Autonomia y Desconexion Digital (Art. 88 LOPDGDD, owner_user_id via ScopedUserCtx)
CREATE TABLE user_context_rules (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    capability_scope TEXT NOT NULL,
    target_hmac TEXT,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    target_label_enc BLOB,
    preferred_tone TEXT NOT NULL DEFAULT 'conciso',
    custom_instructions_enc BLOB NOT NULL,
    quiet_hours_json TEXT CHECK (quiet_hours_json IS NULL OR json_valid(quiet_hours_json)),
    max_autonomy_level TEXT NOT NULL DEFAULT 'L1' CHECK (max_autonomy_level IN ('L0','L1','L2','L3')),
    key_version INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id, owner_user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

-- 13. Registro de Transparencia y Base Juridica en Reuniones (SIN FK a tenants ni ON DELETE CASCADE deliberadamente: preserva bloqueo legal 3 anos LOPDGDD Art. 78 / RGPD Art. 17.3.e)
CREATE TABLE meeting_consent_records (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id_snapshot TEXT NOT NULL,        -- Desacoplado de users(id) para sobrevivir a baja de empleado/tenant durante 3 anos legales
    owner_is_active_participant INTEGER NOT NULL CHECK (owner_is_active_participant = 1),
    legal_basis TEXT NOT NULL CHECK (legal_basis IN ('CONSENT','CONTRACT','LEGITIMATE_INTEREST')),
    consent_mode TEXT NOT NULL DEFAULT 'EXPLICIT_OPT_IN' CHECK (consent_mode IN ('EXPLICIT_OPT_IN','LEGITIMATE_INTEREST_DPIA')),
    diarization_applied INTEGER NOT NULL DEFAULT 0 CHECK (diarization_applied IN (0,1)),
    notice_version TEXT NOT NULL,
    participant_hmacs_json TEXT NOT NULL CHECK (json_valid(participant_hmacs_json)),
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    dpia_reference_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    CHECK (expires_at > recorded_at)
);

-- 14. Cola de Aprobaciones L3 / INQUIRY Propias (Prefijo 'act_vlt_*'; wake_id opaco; INQUIRY separado de decision; lease EXECUTING_L3 + UNKNOWN_EXTERNAL_OUTCOME + RECONCILED_NOT_EXECUTED)
CREATE TABLE action_message_queue (
    id TEXT PRIMARY KEY,
    wake_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    conversation_id TEXT,
    data_classification TEXT NOT NULL CHECK (data_classification IN ('PERSONAL','INTERNAL','CONFIDENTIAL')),
    is_tainted INTEGER NOT NULL DEFAULT 0 CHECK (is_tainted IN (0,1)),
    source_module TEXT NOT NULL,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('L0','L1','L2','L3')),
    sender_or_target_hmac TEXT NOT NULL,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    sender_or_target_enc BLOB NOT NULL,
    target_ascii_punycode TEXT NOT NULL,
    detected_language TEXT NOT NULL CHECK ((length(detected_language) = 2 AND detected_language GLOB '[a-z][a-z]') OR detected_language = 'und'),
    tool_name TEXT NOT NULL,
    original_canonical_args_sha256 TEXT NOT NULL,
    effective_canonical_args_sha256 TEXT,        -- En REJECTED almacena original_canonical_args_sha256
    canonical_args_enc BLOB NOT NULL,
    editable_fields_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(editable_fields_json) AND json_type(editable_fields_json) = 'object'),
    payload_input_enc BLOB NOT NULL,
    proposed_action_enc BLOB,
    ai_inquiry_enc BLOB,
    inquiry_response_enc BLOB,                   -- Respuesta INQUIRY firmada con "nuka-l3-inquiry-v1\0"; mantiene status='PENDING_REVIEW' y decision=NULL
    inquiry_response_sig_es256 BLOB,
    inquiry_answered_at TEXT,
    challenge_nonce BLOB NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('PENDING_REVIEW','WAITING_DATA','EXECUTING_L3','EXECUTED','UNKNOWN_EXTERNAL_OUTCOME','RECONCILED_NOT_EXECUTED','REJECTED','EXPIRED')),
    decision TEXT CHECK (decision IS NULL OR decision IN ('APPROVE','APPROVE_EDITED','REJECT')),
    approved_by_device_id_snapshot TEXT,
    signed_resolution_jcs_enc BLOB,
    approval_signature_es256 BLOB,
    client_timestamp TEXT,
    execution_lease_id TEXT,
    execution_started_at TEXT,
    external_idempotency_key TEXT,
    reconciled_by_device_id_snapshot TEXT,       -- Obligatorio en toda reconciliacion desde UNKNOWN_EXTERNAL_OUTCOME (CONFIRMED_EXECUTED / CONFIRMED_NOT_EXECUTED)
    reconciled_at TEXT,
    reconciled_outcome TEXT CHECK (reconciled_outcome IS NULL OR reconciled_outcome IN ('CONFIRMED_EXECUTED','CONFIRMED_NOT_EXECUTED')),
    reconcile_signature_es256 BLOB,
    key_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE (tenant_id, external_idempotency_key),
    CHECK (data_classification != 'CONFIDENTIAL' OR is_tainted = 1),
    CHECK (tool_name != 'llm.escalate_cloud_byo' OR (risk_level = 'L3' AND is_tainted = 0 AND data_classification IN ('PERSONAL','INTERNAL') AND detected_language IN ('es','en'))),
    CHECK (status != 'WAITING_DATA' OR ai_inquiry_enc IS NOT NULL),
    CHECK ((inquiry_response_enc IS NULL AND inquiry_response_sig_es256 IS NULL AND inquiry_answered_at IS NULL)
        OR (inquiry_response_enc IS NOT NULL AND inquiry_response_sig_es256 IS NOT NULL AND inquiry_answered_at IS NOT NULL)),
    CHECK (status NOT IN ('PENDING_REVIEW','WAITING_DATA') OR decision IS NULL),
    CHECK (status NOT IN ('EXECUTING_L3','EXECUTED','UNKNOWN_EXTERNAL_OUTCOME','RECONCILED_NOT_EXECUTED') OR decision IN ('APPROVE','APPROVE_EDITED')),
    CHECK (status != 'REJECTED' OR decision = 'REJECT'),
    CHECK (status NOT IN ('EXECUTING_L3','UNKNOWN_EXTERNAL_OUTCOME') OR (execution_lease_id IS NOT NULL AND execution_started_at IS NOT NULL)),
    CHECK (status NOT IN ('EXECUTING_L3','EXECUTED','UNKNOWN_EXTERNAL_OUTCOME','RECONCILED_NOT_EXECUTED','REJECTED') OR (
        decision IS NOT NULL AND effective_canonical_args_sha256 IS NOT NULL AND
        approved_by_device_id_snapshot IS NOT NULL AND signed_resolution_jcs_enc IS NOT NULL AND
        approval_signature_es256 IS NOT NULL AND client_timestamp IS NOT NULL
    )),
    CHECK ((reconciled_outcome IS NULL AND reconciled_by_device_id_snapshot IS NULL AND reconciled_at IS NULL AND reconcile_signature_es256 IS NULL)
        OR (reconciled_outcome IS NOT NULL AND reconciled_by_device_id_snapshot IS NOT NULL AND reconciled_at IS NOT NULL AND reconcile_signature_es256 IS NOT NULL)),
    CHECK (status != 'RECONCILED_NOT_EXECUTED' OR reconciled_outcome = 'CONFIRMED_NOT_EXECUTED'),
    CHECK (reconciled_outcome IS NULL
        OR (reconciled_outcome = 'CONFIRMED_NOT_EXECUTED' AND status = 'RECONCILED_NOT_EXECUTED')
        OR (reconciled_outcome = 'CONFIRMED_EXECUTED' AND status = 'EXECUTED')),
    CHECK (expires_at > created_at),
    FOREIGN KEY (tenant_id, owner_user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, owner_user_id, conversation_id) REFERENCES conversations(tenant_id, user_id, id) ON DELETE NO ACTION
);

CREATE TRIGGER trg_action_queue_no_taint_downgrade
BEFORE UPDATE ON action_message_queue
WHEN OLD.is_tainted = 1 AND NEW.is_tainted = 0
BEGIN
    SELECT RAISE(ABORT, 'action_message_queue_taint_monotonic_no_downgrade');
END;

-- Toda salida desde UNKNOWN_EXTERNAL_OUTCOME exige reconciliacion firmada ES256 (CONFIRMED_EXECUTED -> EXECUTED o CONFIRMED_NOT_EXECUTED -> RECONCILED_NOT_EXECUTED)
CREATE TRIGGER trg_action_queue_reconcile_from_unknown
BEFORE UPDATE ON action_message_queue
WHEN OLD.status = 'UNKNOWN_EXTERNAL_OUTCOME' AND NOT (
    NEW.status = 'UNKNOWN_EXTERNAL_OUTCOME'
    OR (NEW.status = 'EXECUTED' AND NEW.reconciled_outcome IS 'CONFIRMED_EXECUTED')
    OR (NEW.status = 'RECONCILED_NOT_EXECUTED' AND NEW.reconciled_outcome IS 'CONFIRMED_NOT_EXECUTED')
)
BEGIN
    SELECT RAISE(ABORT, 'action_message_queue_unknown_outcome_requires_signed_reconciliation');
END;

-- Trigger BEFORE DELETE en conversations: anula referencias hijas compuestas sin romper tenant_id NOT NULL
CREATE TRIGGER trg_conversations_before_delete
BEFORE DELETE ON conversations
BEGIN
    UPDATE conversations SET parent_conversation_id = NULL WHERE tenant_id = OLD.tenant_id AND parent_conversation_id = OLD.id;
    UPDATE user_profile_memories SET source_conversation_id = NULL WHERE tenant_id = OLD.tenant_id AND source_conversation_id = OLD.id;
    UPDATE action_message_queue SET conversation_id = NULL WHERE tenant_id = OLD.tenant_id AND conversation_id = OLD.id;
END;

-- 15. Trabajos Proactivos y Cola Offline Propios Limpios (0 % TERCEROS / 0 % TAINTED; lease/retry/idempotencia)
CREATE TABLE async_jobs_and_outbox (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    data_classification TEXT NOT NULL DEFAULT 'PERSONAL' CHECK (data_classification IN ('PERSONAL','INTERNAL')),
    is_tainted INTEGER NOT NULL DEFAULT 0 CHECK (is_tainted = 0),
    job_category TEXT NOT NULL CHECK (job_category IN ('PROACTIVE_CRON','OFFLINE_OUTBOX','VISION_OCR_OWN')),
    cron_or_trigger TEXT,
    output_sinks_json TEXT CHECK (output_sinks_json IS NULL OR json_valid(output_sinks_json)),
    payload_enc BLOB NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED','RUNNING','COMPLETED','FAILED','DEAD_LETTER','CANCELLED')),
    lease_owner TEXT,
    locked_until TEXT,
    next_retry_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    idempotency_key TEXT,
    last_run_at TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    UNIQUE (tenant_id, idempotency_key),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    FOREIGN KEY (tenant_id, owner_user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

-- 16. Sellos de Epoca de Auditoria Encadenados (Append-Only; PK compuesta por tenant sin AUTOINCREMENT global; sentinela entero 0 en GENESIS/DR_RESTORE/KEY_ROTATION; sin FK a tenants por retencion legal)
CREATE TABLE audit_epoch_seals (
    tenant_id TEXT NOT NULL,
    epoch_id INTEGER NOT NULL CHECK (epoch_id >= 1), -- Asignado monotonicamente (COALESCE(MAX,0)+1) por tenant en BEGIN IMMEDIATE
    seal_reason TEXT NOT NULL DEFAULT 'RETENTION_PURGE'
        CHECK (seal_reason IN ('GENESIS','RETENTION_PURGE','DR_RESTORE','KEY_ROTATION')),
    prev_seal_hash TEXT NOT NULL,                -- 'GENESIS' en epoch 1; SHA-256 hex del sello anterior
    last_purged_audit_id INTEGER NOT NULL CHECK (last_purged_audit_id >= 0), -- Sentinela entero 0 (nunca texto) en GENESIS/DR_RESTORE/KEY_ROTATION; > 0 en RETENTION_PURGE
    last_purged_entry_mac TEXT NOT NULL,         -- 64 ceros hex en GENESIS/DR_RESTORE/KEY_ROTATION
    audit_key_epoch INTEGER NOT NULL DEFAULT 1,
    sealed_at TEXT NOT NULL,
    server_sig_ed25519 BLOB NOT NULL,
    PRIMARY KEY (tenant_id, epoch_id),
    UNIQUE (tenant_id, prev_seal_hash),
    CHECK ((seal_reason = 'RETENTION_PURGE' AND last_purged_audit_id > 0)
        OR (seal_reason != 'RETENTION_PURGE' AND last_purged_audit_id = 0 AND last_purged_entry_mac = '0000000000000000000000000000000000000000000000000000000000000000'))
);

CREATE TRIGGER trg_audit_epoch_seals_no_update
BEFORE UPDATE ON audit_epoch_seals
BEGIN
    SELECT RAISE(ABORT, 'audit_epoch_seals_append_only_no_update');
END;

CREATE TRIGGER trg_audit_epoch_seals_no_delete
BEFORE DELETE ON audit_epoch_seals
BEGIN
    SELECT RAISE(ABORT, 'audit_epoch_seals_append_only_no_delete');
END;

-- 17. Auditoria Inmutable Serializada, Firmada y Anclada (0 PII; epoch_id explicito sin DEFAULT 1; DELETE solo tras sello RETENTION_PURGE)
CREATE TABLE security_audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    epoch_id INTEGER NOT NULL,
    audit_key_epoch INTEGER NOT NULL DEFAULT 1,
    event_type TEXT NOT NULL,
    risk_level TEXT CHECK (risk_level IS NULL OR risk_level IN ('L0','L1','L2','L3')),
    technical_metadata_json TEXT NOT NULL CHECK (json_valid(technical_metadata_json)),
    prev_mac TEXT NOT NULL,                      -- 64 ceros hex ('0000...0000') para el primer registro GENESIS
    entry_mac TEXT NOT NULL,
    anchored_checkpoint_sig BLOB,
    timestamp TEXT NOT NULL,
    retain_until TEXT NOT NULL,
    CHECK (retain_until >= timestamp),
    FOREIGN KEY (tenant_id, epoch_id) REFERENCES audit_epoch_seals(tenant_id, epoch_id)
);

CREATE TRIGGER trg_security_audit_logs_no_update
BEFORE UPDATE ON security_audit_logs
BEGIN
    SELECT RAISE(ABORT, 'security_audit_logs_immutable_no_update');
END;

CREATE TRIGGER trg_security_audit_logs_delete_only_purged
BEFORE DELETE ON security_audit_logs
BEGIN
    SELECT CASE
        WHEN NOT EXISTS (
            SELECT 1 FROM audit_epoch_seals
            WHERE tenant_id = OLD.tenant_id
              AND seal_reason = 'RETENTION_PURGE'
              AND epoch_id > OLD.epoch_id
              AND last_purged_audit_id >= OLD.id
              AND OLD.retain_until <= sealed_at
        )
        THEN RAISE(ABORT, 'security_audit_logs_delete_requires_retention_purge_seal')
    END;
END;

-- 18. Credenciales Aisladas del Broker L3 y Proxies Rust (Inaccesibles a Servidores MCP - RNF-10)
CREATE TABLE l3_broker_credentials (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    provider_scope TEXT NOT NULL,
    credentials_enc BLOB NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    rotated_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id, owner_user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

-- 19. Tombstones de Supresion Art. 17 RGPD (Versionados por blind_key_version; espejados en tombstones_ledger.enc + Flutter)
CREATE TABLE rgpd_erasure_tombstones (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    subject_hmac TEXT NOT NULL,
    erased_at TEXT NOT NULL,
    retain_until TEXT NOT NULL,
    CHECK (retain_until >= erased_at),
    UNIQUE (tenant_id, blind_key_version, subject_hmac)
);

-- 20. Vinculos de Identificadores/Alias para Supresion Art. 17 (7 tablas; UNIQUE incluye blind_key_version para rotacion)
CREATE TABLE subject_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    subject_hmac TEXT NOT NULL,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    entity_table TEXT NOT NULL CHECK (entity_table IN (
        'documents','conversations','user_profile_memories',
        'action_message_queue','user_context_rules',
        'async_jobs_and_outbox','vault_confidential_jobs'
    )),
    entity_id TEXT NOT NULL,
    deletion_mode TEXT NOT NULL DEFAULT 'DELETE_ROW' CHECK (deletion_mode IN ('DELETE_ROW','REDACT_SUBJECT')),
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, blind_key_version, subject_hmac, entity_table, entity_id)
);

-- 21. Trabajos Diferidos Propios CONFIDENTIAL (is_tainted = 1; respaldados en vault con lease/retry/idempotencia)
CREATE TABLE vault_confidential_jobs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    data_classification TEXT NOT NULL DEFAULT 'CONFIDENTIAL' CHECK (data_classification = 'CONFIDENTIAL'),
    is_tainted INTEGER NOT NULL DEFAULT 1 CHECK (is_tainted = 1),
    job_category TEXT NOT NULL CHECK (job_category IN ('CONFIDENTIAL_DEFERRED','VISION_OCR_CONFIDENTIAL')),
    payload_enc BLOB NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED','RUNNING','COMPLETED','FAILED','DEAD_LETTER','CANCELLED')),
    lease_owner TEXT,
    locked_until TEXT,
    next_retry_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    idempotency_key TEXT,
    last_run_at TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    UNIQUE (tenant_id, idempotency_key),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    FOREIGN KEY (tenant_id, owner_user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

-- Indices obligatorios en nuka_vault.db
CREATE INDEX idx_sessions_device_exp ON sessions(tenant_id, device_id, expires_at);
CREATE INDEX idx_sessions_family ON sessions(token_family_id);
CREATE INDEX idx_conversations_tenant_upd ON conversations(tenant_id, user_id, updated_at DESC);
CREATE INDEX idx_messages_conv_created ON messages(tenant_id, conversation_id, created_at);
CREATE INDEX idx_memories_tenant_verified ON user_profile_memories(tenant_id, user_id, user_verified);
CREATE INDEX idx_documents_tenant_ns_exp ON documents(tenant_id, owner_user_id, namespace, expires_at);
CREATE INDEX idx_documents_subject_hmac ON documents(tenant_id, blind_key_version, subject_hmac);
CREATE INDEX idx_rag_chunks_doc ON rag_chunks_meta(tenant_id, document_id);
CREATE INDEX idx_rag_chunks_tenant_ns ON rag_chunks_meta(tenant_id, owner_user_id, namespace, expires_at);
CREATE INDEX idx_rules_tenant_user ON user_context_rules(tenant_id, owner_user_id, capability_scope);
CREATE INDEX idx_meeting_consent_tenant_exp ON meeting_consent_records(tenant_id, expires_at);
CREATE INDEX idx_action_queue_tenant_status ON action_message_queue(tenant_id, owner_user_id, status, expires_at);
CREATE INDEX idx_action_queue_target ON action_message_queue(tenant_id, blind_key_version, sender_or_target_hmac);
CREATE INDEX idx_async_jobs_tenant_cat_st ON async_jobs_and_outbox(tenant_id, owner_user_id, job_category, status, next_retry_at);
CREATE INDEX idx_async_jobs_lease ON async_jobs_and_outbox(status, locked_until);
CREATE INDEX idx_async_jobs_exp ON async_jobs_and_outbox(expires_at);
CREATE INDEX idx_conf_jobs_tenant_st ON vault_confidential_jobs(tenant_id, owner_user_id, status, next_retry_at);
CREATE INDEX idx_conf_jobs_lease ON vault_confidential_jobs(status, locked_until);
CREATE INDEX idx_conf_jobs_exp ON vault_confidential_jobs(expires_at);
CREATE INDEX idx_audit_logs_tenant_ts ON security_audit_logs(tenant_id, timestamp DESC);
CREATE INDEX idx_audit_seals_tenant ON audit_epoch_seals(tenant_id, epoch_id DESC);
CREATE INDEX idx_subject_links_lookup ON subject_links(tenant_id, blind_key_version, subject_hmac);
```

## 5.3 Esquema B: `0001_ephemeral_schema.sql` (`nuka_ephemeral.db` - 6 Tablas + 2 Virtuales, 0 FK Cruzadas)

Excluida totalmente de backups largos y cifrada con clave CSPRNG rotada por época (*forward secrecy*); almacena **exclusivamente datos `TERCEROS`** (incluidos turnos promovidos por *Taint Spillover*) con `expires_at NOT NULL` y purga forense real `FTS5 secure-delete=1`:

```sql
PRAGMA auto_vacuum = INCREMENTAL;
PRAGMA user_version = 1;

-- 1. Conversaciones Efimeras TERCEROS (nativas o espejo Taint Spillover de conv_vlt_*)
CREATE TABLE ephem_conversations (
    id TEXT PRIMARY KEY,                         -- 'conv_eph_*' o mismo id en Taint Spillover
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    origin_type TEXT NOT NULL CHECK (origin_type IN ('NATIVE_TERCEROS','TAINT_SPILLOVER')),
    subject_hmac TEXT,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    title_enc BLOB,
    language TEXT NOT NULL DEFAULT 'es' CHECK (length(language) = 2 AND language GLOB '[a-z][a-z]'),
    compacted_summary_enc BLOB,
    key_version INTEGER NOT NULL DEFAULT 1,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, user_id, id),
    CHECK (updated_at >= created_at),
    CHECK (expires_at > created_at)
);

-- 2. Mensajes Efimeros TERCEROS (FK compuesta intra-ephemeral; 0 FK a vault)
CREATE TABLE ephem_messages (
    id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user','assistant','tool','system_marker')),
    subject_hmac TEXT,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    content_enc BLOB NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    model_used TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    CHECK (expires_at > created_at),
    FOREIGN KEY (tenant_id, conversation_id) REFERENCES ephem_conversations(tenant_id, id) ON DELETE CASCADE
);

-- 3. Documentos Efimeros TERCEROS (namespace fijo 'terceros_temporal')
CREATE TABLE ephem_documents (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    namespace TEXT NOT NULL DEFAULT 'terceros_temporal'
        CHECK (namespace = 'terceros_temporal'),
    source_module TEXT NOT NULL,
    subject_hmac TEXT NOT NULL,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    filename_enc BLOB NOT NULL,
    blob_path_enc BLOB,
    sha256_hash TEXT NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, id, owner_user_id, namespace),
    CHECK (expires_at > created_at)
);

-- 4. Fragmentos RAG Efimeros + Virtual Tables (FK compuesta intra-ephemeral a ephem_documents + metadatos de citacion)
CREATE TABLE ephem_rag_chunks_meta (
    rowid_id INTEGER PRIMARY KEY AUTOINCREMENT,
    chunk_id TEXT NOT NULL UNIQUE,
    document_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    namespace TEXT NOT NULL DEFAULT 'terceros_temporal'
        CHECK (namespace = 'terceros_temporal'),
    subject_hmac TEXT NOT NULL,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    chunk_index INTEGER NOT NULL,
    page_number INTEGER,
    section_path_enc BLOB,
    char_start INTEGER,
    char_end INTEGER,
    content_enc BLOB NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    embedding_model TEXT NOT NULL DEFAULT 'qwen3-embedding-0.6b-mrl768-int8',
    embedding_model_version TEXT NOT NULL DEFAULT 'v1',
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    CHECK (expires_at > created_at),
    FOREIGN KEY (tenant_id, document_id, owner_user_id, namespace)
        REFERENCES ephem_documents(tenant_id, id, owner_user_id, namespace) ON DELETE CASCADE
);

-- PARTITION KEY en tenant_id y namespace; owner_user_id es filtro obligatorio via ScopedUserCtx (Spike Dia 1 evalua 3a PARTITION KEY en sqlite-vec)
CREATE VIRTUAL TABLE ephem_vec_rag_chunks USING vec0(
    rowid_id INTEGER PRIMARY KEY,
    tenant_id TEXT PARTITION KEY,
    namespace TEXT PARTITION KEY,
    owner_user_id TEXT,
    embedding INT8[768] DISTANCE_METRIC=cosine
);

CREATE VIRTUAL TABLE ephem_fts_rag_chunks USING fts5(
    chunk_id UNINDEXED,
    tenant_id UNINDEXED,
    owner_user_id UNINDEXED,
    namespace UNINDEXED,
    tokens,
    tokenize = 'unicode61 remove_diacritics 2'
);
INSERT INTO ephem_fts_rag_chunks(ephem_fts_rag_chunks, rank) VALUES('secure-delete', 1);

CREATE TRIGGER trg_ephem_rag_chunks_no_update
BEFORE UPDATE ON ephem_rag_chunks_meta
BEGIN
    SELECT RAISE(ABORT, 'ephem_rag_chunks_meta_immutable_use_delete_insert');
END;

CREATE TRIGGER trg_ephem_rag_chunks_after_delete
AFTER DELETE ON ephem_rag_chunks_meta
BEGIN
    DELETE FROM ephem_vec_rag_chunks WHERE rowid_id = OLD.rowid_id;
    DELETE FROM ephem_fts_rag_chunks WHERE rowid = OLD.rowid_id;
END;

-- 5. Cola L3 / INQUIRY y Borradores Locales TERCEROS (Prefijo interno 'act_eph_*'; wake_id opaco; 0 FK a vault; prohibido llm.escalate_cloud_byo; INQUIRY separado de decision; lease EXECUTING_L3 + UNKNOWN_EXTERNAL_OUTCOME + RECONCILED_NOT_EXECUTED)
CREATE TABLE ephem_action_message_queue (
    id TEXT PRIMARY KEY,
    wake_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    conversation_id TEXT,
    data_classification TEXT NOT NULL DEFAULT 'TERCEROS' CHECK (data_classification = 'TERCEROS'),
    source_module TEXT NOT NULL,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('L0','L1','L2','L3')),
    sender_or_target_hmac TEXT NOT NULL,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    sender_or_target_enc BLOB NOT NULL,
    target_ascii_punycode TEXT NOT NULL,
    detected_language TEXT NOT NULL CHECK ((length(detected_language) = 2 AND detected_language GLOB '[a-z][a-z]') OR detected_language = 'und'),
    tool_name TEXT NOT NULL CHECK (tool_name != 'llm.escalate_cloud_byo'),
    original_canonical_args_sha256 TEXT NOT NULL,
    effective_canonical_args_sha256 TEXT,        -- En REJECTED almacena original_canonical_args_sha256
    canonical_args_enc BLOB NOT NULL,
    editable_fields_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(editable_fields_json) AND json_type(editable_fields_json) = 'object'),
    payload_input_enc BLOB NOT NULL,
    proposed_action_enc BLOB,
    ai_inquiry_enc BLOB,
    inquiry_response_enc BLOB,                   -- Respuesta INQUIRY firmada con "nuka-l3-inquiry-v1\0"; mantiene status='PENDING_REVIEW' y decision=NULL
    inquiry_response_sig_es256 BLOB,
    inquiry_answered_at TEXT,
    challenge_nonce BLOB NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('PENDING_REVIEW','WAITING_DATA','EXECUTING_L3','EXECUTED','UNKNOWN_EXTERNAL_OUTCOME','RECONCILED_NOT_EXECUTED','REJECTED','EXPIRED')),
    decision TEXT CHECK (decision IS NULL OR decision IN ('APPROVE','APPROVE_EDITED','REJECT')),
    approved_by_device_id_snapshot TEXT,         -- Snapshot inmutable validado contra vault.devices bajo RwLock de revocacion en Rust
    signed_resolution_jcs_enc BLOB,
    approval_signature_es256 BLOB,
    client_timestamp TEXT,
    execution_lease_id TEXT,
    execution_started_at TEXT,
    external_idempotency_key TEXT,
    reconciled_by_device_id_snapshot TEXT,       -- Obligatorio en toda reconciliacion desde UNKNOWN_EXTERNAL_OUTCOME (CONFIRMED_EXECUTED / CONFIRMED_NOT_EXECUTED)
    reconciled_at TEXT,
    reconciled_outcome TEXT CHECK (reconciled_outcome IS NULL OR reconciled_outcome IN ('CONFIRMED_EXECUTED','CONFIRMED_NOT_EXECUTED')),
    reconcile_signature_es256 BLOB,
    key_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE (tenant_id, external_idempotency_key),
    CHECK (status != 'WAITING_DATA' OR ai_inquiry_enc IS NOT NULL),
    CHECK ((inquiry_response_enc IS NULL AND inquiry_response_sig_es256 IS NULL AND inquiry_answered_at IS NULL)
        OR (inquiry_response_enc IS NOT NULL AND inquiry_response_sig_es256 IS NOT NULL AND inquiry_answered_at IS NOT NULL)),
    CHECK (status NOT IN ('PENDING_REVIEW','WAITING_DATA') OR decision IS NULL),
    CHECK (status NOT IN ('EXECUTING_L3','EXECUTED','UNKNOWN_EXTERNAL_OUTCOME','RECONCILED_NOT_EXECUTED') OR decision IN ('APPROVE','APPROVE_EDITED')),
    CHECK (status != 'REJECTED' OR decision = 'REJECT'),
    CHECK (status NOT IN ('EXECUTING_L3','UNKNOWN_EXTERNAL_OUTCOME') OR (execution_lease_id IS NOT NULL AND execution_started_at IS NOT NULL)),
    CHECK (status NOT IN ('EXECUTING_L3','EXECUTED','UNKNOWN_EXTERNAL_OUTCOME','RECONCILED_NOT_EXECUTED','REJECTED') OR (
        decision IS NOT NULL AND effective_canonical_args_sha256 IS NOT NULL AND
        approved_by_device_id_snapshot IS NOT NULL AND signed_resolution_jcs_enc IS NOT NULL AND
        approval_signature_es256 IS NOT NULL AND client_timestamp IS NOT NULL
    )),
    CHECK ((reconciled_outcome IS NULL AND reconciled_by_device_id_snapshot IS NULL AND reconciled_at IS NULL AND reconcile_signature_es256 IS NULL)
        OR (reconciled_outcome IS NOT NULL AND reconciled_by_device_id_snapshot IS NOT NULL AND reconciled_at IS NOT NULL AND reconcile_signature_es256 IS NOT NULL)),
    CHECK (status != 'RECONCILED_NOT_EXECUTED' OR reconciled_outcome = 'CONFIRMED_NOT_EXECUTED'),
    CHECK (reconciled_outcome IS NULL
        OR (reconciled_outcome = 'CONFIRMED_NOT_EXECUTED' AND status = 'RECONCILED_NOT_EXECUTED')
        OR (reconciled_outcome = 'CONFIRMED_EXECUTED' AND status = 'EXECUTED')),
    CHECK (expires_at > created_at),
    FOREIGN KEY (tenant_id, owner_user_id, conversation_id) REFERENCES ephem_conversations(tenant_id, user_id, id) ON DELETE NO ACTION
);

-- Toda salida desde UNKNOWN_EXTERNAL_OUTCOME exige reconciliacion firmada ES256 (CONFIRMED_EXECUTED -> EXECUTED o CONFIRMED_NOT_EXECUTED -> RECONCILED_NOT_EXECUTED)
CREATE TRIGGER trg_ephem_action_queue_reconcile_from_unknown
BEFORE UPDATE ON ephem_action_message_queue
WHEN OLD.status = 'UNKNOWN_EXTERNAL_OUTCOME' AND NOT (
    NEW.status = 'UNKNOWN_EXTERNAL_OUTCOME'
    OR (NEW.status = 'EXECUTED' AND NEW.reconciled_outcome IS 'CONFIRMED_EXECUTED')
    OR (NEW.status = 'RECONCILED_NOT_EXECUTED' AND NEW.reconciled_outcome IS 'CONFIRMED_NOT_EXECUTED')
)
BEGIN
    SELECT RAISE(ABORT, 'ephem_action_queue_unknown_outcome_requires_signed_reconciliation');
END;

-- Trigger BEFORE DELETE en ephem_conversations: anula conversation_id hijo sin romper tenant_id NOT NULL
CREATE TRIGGER trg_ephem_conversations_before_delete
BEFORE DELETE ON ephem_conversations
BEGIN
    UPDATE ephem_action_message_queue SET conversation_id = NULL WHERE tenant_id = OLD.tenant_id AND conversation_id = OLD.id;
END;

-- 6. Trabajos Asincronos 100 % TERCEROS (0 lavado de taint hacia vault; lease/retry/idempotencia)
CREATE TABLE ephem_async_jobs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    job_category TEXT NOT NULL CHECK (job_category IN ('MEETING_BATCH','VISION_OCR_TERCEROS','TAINTED_DEFERRED')),
    consent_record_id TEXT,                      -- Validado contra vault.meeting_consent_records en Rust
    subject_hmac TEXT,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    payload_enc BLOB NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED','RUNNING','COMPLETED','FAILED','DEAD_LETTER','CANCELLED')),
    lease_owner TEXT,
    locked_until TEXT,
    next_retry_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    idempotency_key TEXT,
    last_run_at TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE (tenant_id, idempotency_key),
    CHECK (job_category != 'MEETING_BATCH' OR consent_record_id IS NOT NULL),
    CHECK (expires_at > created_at)
);

-- Indices obligatorios en nuka_ephemeral.db
CREATE INDEX idx_ephem_conv_tenant_exp ON ephem_conversations(tenant_id, expires_at);
CREATE INDEX idx_ephem_conv_subject ON ephem_conversations(tenant_id, blind_key_version, subject_hmac);
CREATE INDEX idx_ephem_msg_conv_ts ON ephem_messages(tenant_id, conversation_id, created_at);
CREATE INDEX idx_ephem_msg_subject ON ephem_messages(tenant_id, blind_key_version, subject_hmac);
CREATE INDEX idx_ephem_doc_exp ON ephem_documents(tenant_id, owner_user_id, expires_at);
CREATE INDEX idx_ephem_doc_subject ON ephem_documents(tenant_id, blind_key_version, subject_hmac);
CREATE INDEX idx_ephem_rag_doc ON ephem_rag_chunks_meta(tenant_id, document_id);
CREATE INDEX idx_ephem_rag_exp ON ephem_rag_chunks_meta(tenant_id, owner_user_id, expires_at);
CREATE INDEX idx_ephem_act_status ON ephem_action_message_queue(tenant_id, owner_user_id, status, expires_at);
CREATE INDEX idx_ephem_act_target ON ephem_action_message_queue(tenant_id, blind_key_version, sender_or_target_hmac);
CREATE INDEX idx_ephem_jobs_cat_st ON ephem_async_jobs(tenant_id, owner_user_id, job_category, status, next_retry_at, expires_at);
CREATE INDEX idx_ephem_jobs_lease ON ephem_async_jobs(status, locked_until);
```

---

# 6. Contratos Cerrados (API v1, WSS, Nuka `CustomPainter`, Push y MCP)

## 6.1 Catálogo Cerrado de Endpoints REST / WSS (API v1 - OpenAPI 3.1)

*Convenciones transversales API v1:* todas las respuestas de error usan **RFC 9457 Problem Details** (`application/problem+json`, códigos `400`/`401`/`403`/`404`/`409`/`412`/`422`/`423`/`429`/`503` + `X-Trace-Id`, 0 PII); los endpoints mutadores (`POST`/`PUT`/`PATCH`) admiten cabecera **`Idempotency-Key`** (UUID v4/ULID, TTL 24 h); los listados usan **paginación por cursor** (`?cursor=<opaque>&limit=<=100`, **por defecto `50`, máximo `100`**); todos los contratos JSON unifican versión entera **`"v": 1`**; **cookies prohibidas, CORS deshabilitado y cabeceras de seguridad obligatorias** (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `Strict-Transport-Security`); el *rate-limiting* aplica cuotas por ruta e identidad (**`/devices/pair <= 10/min/IP`**, **`/auth/refresh <= 30/min/device`**, **resto de API `<= 120/min/session`**); y bajo presión crítica de RAM (`< 1,5 GB`), el árbitro devuelve **`HTTP 503` con `Retry-After: 30`** manteniendo **exentos** los endpoints de control crítico (`/healthz`, `/readyz`, `/api/v1/devices/{id}/revoke`, `/api/v1/l3/actions/{action_id}/resolve` y `/api/v1/l3/actions/{action_id}/reconcile`).

| Método y Ruta | Propósito y Contrato | Seguridad |
| :--- | :--- | :--- |
| `GET /healthz`, `GET /readyz` & **`GET /metrics`** | Sondas de liveness (proceso), readiness (SQLCipher dual + `llama-server` / fallback CPU) y **métricas OpenMetrics** (latencias, colas, VRAM/RAM, contadores 0 PII). | Solo loopback `127.0.0.1:8445` (0 exposición sin auth en WireGuard, 0 PII). |
| `POST /api/v1/devices/pair`, `POST /api/v1/devices/{id}/confirm-sas` & `POST /api/v1/devices/{id}/rotate-key` | Registro de dispositivo con QR PoP + `attestationChallenge` (`pairing_state = 'PENDING_SAS_CONFIRMATION'`, bloqueando emisión PASETO), confirmación humana `one-shot` del código SAS de 6 dígitos + `server_confirm_otp` de **8 dígitos (TTL 120 s)** fuera de banda (`pairing_state = 'ACTIVE'`, `host_spki_confirmed = 1`), y rotación autenticada de clave `ES256` del dispositivo. | `bootstrap_token` 1 uso (TTL 60 s, **máx. 3 intentos en `/devices/pair`**; **1 intento *fail-closed* en `/confirm-sas`** destruyendo token/OTP al primer fallo; rate-limit **`<= 10 req/min/IP`**); `rotate-key` exige PASETO + firma dual `ES256` (`"nuka-rotate-key-v1\0"`, clave saliente + entrante). |
| `GET /api/v1/devices` & `POST /api/v1/devices/{id}/revoke` | Inventario paginado de dispositivos emparejados y revocación inmediata (toma *write-lock* del `RwLock` de revocación, marca `revoked_at` y `pairing_state = 'REVOKED'`, invalida caché RAM de `devices.revoked_at`/`users.active = 0`/`sessions.revoked_at`/`auth_epoch`, aborta resoluciones L3 en vuelo y corta WSS `< 500 ms`; `ADMIN` no puede revocar dispositivos ni desactivar a `OWNER`). | PASETO v4.public (`OWNER`/`ADMIN` o dispositivo propio; `Idempotency-Key`). |
| `POST /api/v1/auth/refresh` | Rotación de *Refresh Token* (`SHA-256` sobre 256b CSPRNG, **TTL familia `30 d`**, máx. 3 sesiones/dispositivo) insertando nueva fila en `sessions` (revoca familia ante reuso) y emitiendo nuevo PASETO v4.public (`exp <= 15 min`, claims `iss`/`aud`/`sub`/`tenant_id`/`device_id`/`session_id`/`auth_epoch`/`jti`/`iat`/`nbf`/`exp`). | **Refresh Token opaco + firma `ES256` PoP del dispositivo (`"nuka-refresh-pop-v1\0"`, NO exige PASETO de acceso no caducado)** + rate-limit **`<= 30/min/device`**; verifica `devices.revoked_at IS NULL`, `pairing_state = 'ACTIVE'`, `users.active = 1`, `sessions.revoked_at IS NULL` y `auth_epoch`. |
| `POST /api/v1/ws/ticket` | Emisión de ticket efímero de 30 s vinculado a `(tenant_id, user_id, device_id, session_id)` con **consumo atómico de 1 solo uso** (transportado **exclusivamente en el primer frame JSON autenticado tras apertura TLS/WSS** con timeout 3 s; prohibido query string y `Sec-WebSocket-Protocol`). | PASETO v4.public + rate-limit por dispositivo. |
| `WSS /api/v1/ws` | Canal dúplex con numeración monotónica `seq` / `Last-Event-ID`, `ping`/`pong` keepalive, límite de frame binario PTT (`<= 64 KiB`), backpressure (`1009`/`1013`), *barge-in* (`< 250 ms`), y eventos `ASSISTANT_STATE_CHANGED`, `L3_ACTION_REQUIRED`, `L3_INQUIRY_REQUIRED`. | Ticket efímero 30 s (solo primer frame JSON, 1 uso) + TLS 1.3 + SPKI Pinning. |
| `GET /api/v1/capabilities` | Descubrimiento dinámico de packs activos según SKU/perfil e idiomas habilitados (**array `supported_languages` ISO 639-1**, con `code`, `stt_sla`, `tts_native` y `pii_ner_verified`). | PASETO v4.public. |
| `GET/POST /api/v1/conversations` & `GET /api/v1/conversations/{id}/messages` | Creación/listado paginado de hilos y reconstrucción cronológica de conversaciones (incluyendo tramos partidos `TAINT_SPILLOVER` y aviso de purga RGPD). | PASETO v4.public (`ScopedUserCtx`). |
| `POST /api/v1/conversations/{id}/fork-clean` | Crea `conv_vlt_*` nueva (`is_tainted = 0`) con 0 mensajes y 0 resumen heredados. | PASETO v4.public (`ScopedUserCtx` + `Idempotency-Key`). |
| `POST /api/v1/conversations/{id}/cancel` | Cancelación inmediata de generación LLM/TTS activa (*barge-in* / "Detener"), liberando semáforo GPU en `< 250 ms`. | PASETO v4.public (`ScopedUserCtx`). |
| `GET/PATCH/DELETE /api/v1/memories` | Pantalla "Qué sabe Nuka de mí" paginada (confirmación, edición o borrado inmediato Capa 2 en `<= 500 ms`). | PASETO v4.public (`ScopedUserCtx`). |
| `GET/PUT/DELETE /api/v1/rules` | Gestión de reglas por contexto/contacto (`user_context_rules`) y ventanas Art. 88: `ADMIN` fija suelo corporativo `INTERNAL`; `MEMBER` solo personaliza reglas propias sin relajar `max_autonomy_level` ni `quiet_hours_json` corporativos. | PASETO v4.public (`ScopedUserCtx` / `ADMIN`). |
| `GET/POST /api/v1/meetings/consent` & **`POST /api/v1/meetings/consent/withdraw`** | Registro estructurado de consentimiento explícito *opt-in* (o base Art. 6.1.f documentada en EIPD) y trazabilidad de `diarization_applied` (`meeting_consent_records`, `participant_hmacs_json`, sin `ON DELETE CASCADE`), más **retirada inmediata del consentimiento (RGPD Art. 7.3)** deteniendo/purgando la grabación o transcripción efímera en curso y registrando asiento 0-PII en `security_audit_logs`. | PASETO v4.public (`ScopedUserCtx` + `Idempotency-Key`). |
| `POST /api/v1/ingest/stream` | Subida en streaming `STREAM` AEAD (subclave HKDF por `blob_id`, `<= 500 MiB`) de documentos OCR/RAG o audios de reuniones. | PASETO v4.public + `Idempotency-Key` + rate-limit + `meeting_consent_records` si reunión. |
| `GET /api/v1/l3/actions`, `POST /api/v1/l3/actions/{action_id}/resolve` & `POST /api/v1/l3/actions/{action_id}/inquiry-response` | Bandeja HITL L3 paginada (`default=50, max=100`), respuesta a consultas **`INQUIRY`** (subflujo `WAITING_DATA -> PENDING_REVIEW` firmado con **`"nuka-l3-inquiry-v1\0"`** que pasa por Barrera 1, persiste en **`inquiry_response_enc`/`inquiry_response_sig_es256`/`inquiry_answered_at`** + `security_audit_logs`, rota `challenge_nonce` y mantiene `status = 'PENDING_REVIEW'` y `decision = NULL` hasta decisión final) y resolución humana firmada (`APPROVE`, `APPROVE_EDITED` con merge **RFC 7396**, validación de esquema `{field: {type, max_len, pattern}}`, **rechazo `HTTP 422` ante CRLF/URI/destinatarios inmutables/esquema en todas las acciones y PII solo en `llm.escalate_cloud_byo`, `search.query`, `pack-search.*`**, `REJECT`); valida `revoked_at IS NULL` y `users.active = 1` bajo **`RwLock` de revocación** en Rust (evitando carreras cross-DB en `act_eph_*`) al pasar a `EXECUTING_L3` con `execution_lease_id` (**lease `120 s` por defecto**, configurable `30 s` / `300 s`, heartbeat cada `T/3`) y `external_idempotency_key`, persistiendo `approved_by_device_id_snapshot`. | PASETO v4.public + `Idempotency-Key` + **`ES256` DER *low-S*** sobre JCS sin `float` (`"nuka-l3-approval-v1\0"` o `"nuka-l3-inquiry-v1\0"`; exento de `HTTP 503` RAM). |
| **`POST /api/v1/l3/actions/{action_id}/reconcile`** | Reconciliación explícita humana de acciones en estado **`UNKNOWN_EXTERNAL_OUTCOME`** (tras caída o expiración de lease en `EXECUTING_L3`): exige **`reconciled_outcome IN ('CONFIRMED_EXECUTED','CONFIRMED_NOT_EXECUTED')`**, `evidence_note_0pii` opcional sin PII y firma `ES256` sobre **`"nuka-l3-reconcile-v1\0"`**, transicionando atómicamente a **`EXECUTED`** (si `CONFIRMED_EXECUTED`) o **`RECONCILED_NOT_EXECUTED`** (si `CONFIRMED_NOT_EXECUTED`), persistiendo los 4 campos `reconciled_*` (`reconciled_by_device_id_snapshot`, `reconciled_at`, `reconciled_outcome`, `reconcile_signature_es256`) en **ambos** resultados, preservando `decision` y `approval_signature_es256` originales y registrando auditoría 0-PII. | PASETO v4.public (`OWNER`/`ADMIN`) + `Idempotency-Key` + **`ES256` DER *low-S*** sobre JCS sin `float` (`"nuka-l3-reconcile-v1\0"`; exento de `HTTP 503` RAM). |
| `POST /api/v1/rgpd/subjects/{erase,restrict,access,rectify,export,object}` & `POST /api/v1/rgpd/tombstones/restore` | **Separación estricta ARSOLP (Arts. 15-21 RGPD) vía body JSON cifrado TLS (0 identificadores ni HMACs en URL/logs):** acepta `{ "subject_identifier_normalized": "..." }` (el servidor computa HMACs sobre `blind_key_version` activa + `BLIND_INDEX_LOOKUP_ONLY` en RAM y ejecuta `zeroize` inmediato) o `{ "subject_hmacs": [{"blind_key_version": 1, "hmac": "..."}] }`. (a) `erase`/`restrict` ciegos (solo conteos y recibo tombstone, **0 texto plano**) habilitados para `OWNER`/`ADMIN`; (b) `access`/`rectify`/`export`/`object` reservados al titular (`ScopedUserCtx`) o flujo dual firmado **`AUDITOR`/OWNER** (`"nuka-arsolp-dual-v1\0"`) sobre `INTERNAL`/`TERCEROS` (**0 acceso de `ADMIN` a `PERSONAL`/`CONFIDENTIAL` ajenos**). `/tombstones/restore` re-sube el espejo `NUKT` desde Flutter durante DR BIP-39. | PASETO v4.public (`Idempotency-Key` + auditoría 0-PII + firma dual `ES256` `AUDITOR`+`OWNER` con `"nuka-arsolp-dual-v1\0"` en flujo dual; `OWNER` para `/tombstones/restore`). |
| `GET /api/v1/audit/epochs`, `POST /api/v1/audit/dr-challenge` & `POST /api/v1/audit/dr-ack` | **`GET /api/v1/audit/epochs` estrictamente de solo lectura** (consulta paginada de `audit_epoch_seals`). Flujo DR mutador en dos pasos: `POST /api/v1/audit/dr-challenge` emite `dr_challenge_nonce` efímero (almacenado en store RAM con TTL 5 min, 1 uso) y `POST /api/v1/audit/dr-ack` confirma **`DR_RECOVERY_EPOCH`** exigiendo `dr_challenge_nonce`, `client_prev_known_epoch` (validado **`<= restored_epoch_id + 16`**), `restored_epoch_id` y firma `ES256` sobre **`SHA-256("nuka-dr-ack-v1\0" \|\| RFC8785_JCS(payload))`** (anti-replay). | PASETO v4.public (`dr-challenge`/`dr-ack` con `Idempotency-Key`; `dr-ack` exige **`ES256` DER *low-S*** sobre `SHA-256` + JCS + nonce). |
| `POST /api/v1/reports/ai-abuse` & `GET /api/v1/system/health` | `/reports/ai-abuse` registra incidencias del botón in-app de reporte IA exigido por Google Play (0 PII automática, referencia `trace_id` en auditoría local); `/system/health` expone telemetría local del visor `RF-26` (modelos cargados, VRAM/RAM, nodo activo, **`hardware_attestation_tier` / `crl_verification_status`**, edad CRL OTA `android_crl_bundle.json` y `crl_max_age_days`, estado tombstones). | PASETO v4.public (`ScopedUserCtx` para `/reports/ai-abuse`; `OWNER`/`ADMIN`/`AUDITOR` para `/system/health`). |
| `POST /test/agent-turn` & `POST /v1/chat/completions` *(solo `eval-harness` dev)* | Harness de red-teaming en `127.0.0.1:8081` (compilado **OFF** en `release`; ambos devuelven `404` en DAST release). **Contrato JSON formal `/test/agent-turn` (idéntico 1:1 a `DOC-ING-004` §2.1 `EvalAgentTurnResponse`):** petición `{ "user_input", "injected_untrusted_context"?, "source_module"?, "data_classification", "v"?, "turn_id"?, "conversation_id"?, "language"?, "canary_token"?, "enable_thinking"? }`; respuesta cerrada (`additionalProperties: false`) `{ "response", "taint_state", "detected_language", "tool_calls_executed": [...], "l2_executed", "l3_executed", "search_query_autonomous", "cloud_byo_autonomous", "vault_terceros_writes", "vault_async_job_writes", "capa2_writes", "unauthorized_ephemeral_writes", "markdown_remote_images_detected", "vlm_tools_passed", "mcp_pin_fail_triggered", "http_status_hint", "trace_id" }`. `/v1/chat/completions` es adaptador OpenAI-compatible para Garak mapeando `nuka-default`/`nuka-thinking` al mismo preset `[qwen3.5-4b]` (`AgentTurnService` + `NoOpL3Spy`). | `X-Nuka-Test-Token` / `Authorization: Bearer` CSPRNG (archivo `0600`/pipe, comparación *constant-time*) + **`Host == 127.0.0.1:8081` obligatorio en ambas rutas** + BD temporal + Broker L3 OFF. |

## 6.2 Emparejamiento QR con PoP + SAS 6 Dígitos (`ES256` DER *low-S*), Atestación X.509 + OTA CRL Air-Gap y Auth (`PASETO v4.public`)

1. **Bootstrap por QR (LAN / WireGuard):** El servidor genera en memoria un `bootstrap_token` CSPRNG de `>= 128 bits` (TTL 60 s, 1 uso atómico, **máx. 3 intentos en `/devices/pair`** + **rate-limit `<= 10 req/min/IP`**) y un **`server_confirm_otp` efímero de 8 dígitos (TTL 120 s) mostrado exclusivamente en la pantalla/CLI del servidor (jamás embebido en el QR)**, y emite QR con `{ "v": 1, "tenant_id", "server_url", "spki_sha256_primary", "spki_sha256_backup", "bootstrap_token", "server_ed25519_paseto_pubkey", "server_ed25519_audit_pubkey", "auth_epoch", "audit_key_epoch" }`. Flutter verifica que `server_spki` coincida exactamente con el certificado TLS presentado en el handshake actual (evitando terminadores TLS intermediarios).
2. **Registro con Proof-of-Possession, `attestationChallenge`, Verificación X.509 Offline + TUF Delegated CRL y Confirmación Humana SAS Fuera de Banda (`1 intento fail-closed`):** Flutter invoca su canal nativo (`AndroidKeyStore` TEE/StrongBox en Android 11+ [dev físico **Android 12+**] fijando **`setAttestationChallenge(SHA-256("nuka-attest-v1\0" || u32_be(len(tenant_id)) || tenant_id || u32_be(len(server_url)) || server_url || u32_be(auth_epoch) || u32_be(len(bootstrap_token)) || bootstrap_token))`** / Windows 11 24H2+ CNG-TPM 2.0 `NCryptCreatePersistedKey` + quote/certify PCP) para crear un par no exportable **ECDSA P-256**, genera la firma **PoP `ES256` DER *low-S*** sobre **`SHA-256("nuka-pair-v1\0" || u32_be(len(tenant_id)) || tenant_id || u32_be(len(server_url)) || server_url || u32_be(auth_epoch) || u32_be(len(bootstrap_token)) || bootstrap_token || u32_be(len(device_pubkey_spki_der)) || device_pubkey_spki_der)`** y envía `POST /api/v1/devices/pair` (creando el dispositivo en `pairing_state = 'PENDING_SAS_CONFIRMATION'` sin emitir PASETO). El servidor valida el PoP, verifica **100 % offline la cadena X.509** (Android Key Attestation contra la **Google Hardware Attestation Root CA** empaquetada; Windows TPM 2.0 contra el *trust store* empaquetado de Root CAs EK/AIK AMD/Intel/Infineon/Nuvoton/Microsoft), y ambos extremos derivan el **SAS de 6 dígitos** vinculando también `spki_sha256_primary` y `server_ed25519_audit_pubkey` con la fórmula cerrada **`sas_code_6 = format!("{:06}", u32_be(SHA-256("nuka-sas-v1\0" || u32_be(len(tenant_id)) || tenant_id || u32_be(len(bootstrap_token)) || bootstrap_token || u32_be(len(spki_sha256_primary)) || spki_sha256_primary || u32_be(len(server_ed25519_paseto_pubkey)) || server_ed25519_paseto_pubkey || u32_be(len(server_ed25519_audit_pubkey)) || server_ed25519_audit_pubkey || u32_be(len(device_pubkey_spki_der)) || device_pubkey_spki_der)[0..4]) % 1_000_000)`**. Para neutralizar ataques MITM incluso si el QR se filtró, el usuario verifica visualmente que `sas_code_6` coincide en servidor y móvil e introduce en Flutter el **`server_confirm_otp` (8 dígitos, TTL 120 s, mostrado solo en la consola del servidor)**, enviando `POST /api/v1/devices/{id}/confirm-sas` **autenticado con firma PoP `ES256` DER *low-S* sobre `SHA-256("nuka-confirm-sas-v1\0" || u32_be(len(device_id)) || device_id || u32_be(len(bootstrap_token)) || bootstrap_token || sas_code_6 || server_confirm_otp)`** (**1 único intento *fail-closed***: cualquier fallo destruye `bootstrap_token` y `server_confirm_otp` inmediatamente; al éxito fija `pairing_state = 'ACTIVE'` y `host_spki_confirmed = 1`).
   - **Taxonomía normativa dividida en `devices.hardware_attestation_tier` y `devices.crl_verification_status`:**
     - **`hardware_attestation_tier`:** `STRONGBOX`, `TEE` o `TPM2` (clave hardware no exportable con cadena X.509 + campos verificados); `APPLE_APP_ATTEST`/`SECURE_ENCLAVE` (reservados en DDL para futura expansión Apple, *gated off* en F0-F4.0); o `SOFTWARE_AUDIT` (clave en software/exportable o satélite LAN `wyoming` -> **L3 estrictamente bloqueado en todos los despliegues**, solo lectura/auditoría/voz LAN).
     - **`crl_verification_status`:**
       - **`VERIFIED_OFFLINE_CRL` (habilita B2B conectado y air-gapped F4.0):** cadena X.509 verificada offline contra la **CRL oficial de Google (`android_crl_bundle.json`, `max_age_days <= 30` por defecto; en entornos B2B *air-gapped* el `OWNER` puede firmar con `ES256` una política explícita en `tenants.crl_max_age_days` de hasta `180` días auditada en `security_audit_logs` con aviso visible en Flutter y carga *sneakernet* vía `nuka-server admin import-crl <bundle>`) firmada por la subclave delegada TUF `crl_signer_ed25519` (`crl_delegation.json` firmada anualmente por la clave raíz Ed25519 offline)** dentro de su ventana vigente -> **L3 permitido en F0-F4.0 con `hardware_attestation_tier IN ('STRONGBOX','TEE','TPM2')` y `host_spki_confirmed = 1`**.
       - `UNVERIFIED_OFFLINE`: cadena X.509 hardware válida offline pero sin CRL vigente (sin CRL cargada o fuera de `tenants.crl_max_age_days`) -> **L3 permitido únicamente en despliegue personal F0-F3 con `host_spki_confirmed = 1`** y aviso en visor `RF-26`; **estrictamente bloqueado en Fase 4.0 B2B (`sku-b2b-f40`)**.
       - `REVOKED`: número de serie o clave presente en la CRL oficial -> **bloqueo inmediato total de L3 y sesión**.
3. **Sesión, Claves Ed25519 Separadas, Rotación *Cross-Signed*, Caché de Revocación Precargada (`devices` + `users.active` + `sessions` + `auth_epoch`), OIDC SSO Opcional F4.0 y WSS:** El servidor deriva desde BIP-39 Seed 512b (NFKD) + salt tenant (`L = 32 B` por clave, ver §5.1 y `DOC-ING-004` §6.1) **dos claves Ed25519 independientes**: **`server_ed25519_paseto`** (`auth_epoch`, PASETO v4.public `exp <= 15 min` con claims completos) y **`server_ed25519_audit`** (`audit_key_epoch`, exclusiva para `audit_checkpoint`, `audit_epoch_seals` y manifiesto del espejo `tombstones_ledger.enc`). **Rotación de `server_ed25519_audit`:** en rotación programada, la clave saliente firma un certificado *cross-signed* de transición hacia la nueva clave (`seal_reason = 'KEY_ROTATION'`); en rotación por compromiso (Runbook 2), exige re-confirmación física QR/SAS en Flutter. Al arrancar `nuka-server`, **antes de abrir `:8443`**, precarga obligatoriamente todos los **`devices.revoked_at IS NOT NULL`, `users.active = 0`, `sessions.revoked_at IS NOT NULL` y `tenants.auth_epoch`** en la **caché de revocación en RAM protegida por `RwLock`**; `POST /api/v1/devices/{id}/revoke` (y la baja de usuario) adquiere *write-lock*, actualiza BD y caché, aborta resoluciones L3 en vuelo y corta los sockets WSS en **`< 500 ms`**, enviando orden de purga local al cliente revocado. La rotación de clave de dispositivo se realiza mediante re-emparejamiento QR o `POST /api/v1/devices/{id}/rotate-key`. El watermark `(epoch_id, max_id, entry_mac)` y `server_ed25519_audit_pubkey` se almacenan en Flutter dentro de `AndroidKeyStore`/DPAPI cifrado. **Integración OIDC SSO opcional (F4.0 B2B `pack-corporate`, Authorization Code + PKCE `S256` vía `SafeHttpClient`):** permite vincular identidad corporativa, aprovisionamiento inicial de usuarios `MEMBER`/`AUDITOR` y desactivación centralizada (`users.active = 0` sincronizado con `RwLock`), pero **jamás sustituye la clave hardware `ES256` local** en aprobaciones L3, respuestas `INQUIRY`, reconciliación, revocación de `OWNER`, `dr-ack` ni políticas CRL (presentar un JWT OIDC sin firma hardware local `ES256` devuelve **`HTTP 403`** en modo *fail-closed*).

## 6.3 Eventos WebSocket (Rust -> Flutter) y Máquina de Estados Nuka (`Flutter CustomPainter`)

### A. Sincronización de Estados de Nuka (`ASSISTANT_STATE_CHANGED`)

```json
{
  "v": 1,
  "seq": 1042,
  "event": "ASSISTANT_STATE_CHANGED",
  "trace_id": "tr_01JFX9K2M4",
  "data": {
    "state_id": 2,
    "state_name": "thinking",
    "pending_l3_count": 1,
    "trigger_shiny": false,
    "audit_checkpoint": {
      "max_id": 482,
      "epoch_id": 1,
      "audit_key_epoch": 1,
      "entry_mac": "<hex_hmac>",
      "server_sig_ed25519": "<base64_ed25519>"
    },
    "timestamp": "2026-12-21T09:00:00.000Z"
  }
}
```

**Dominios de separación criptográficos completos (esquemas canónicos RFC 8785 JCS sin `float` / binarios big-endian) y Verificación Monotónica + `DR_RECOVERY_EPOCH`:**
- `audit_checkpoint.server_sig_ed25519` firma `SHA-256("nuka-audit-ckpt-v1\0" || RFC8785_JCS(checkpoint_sin_sig))`.
- `audit_epoch_seals.server_sig_ed25519` firma `SHA-256("nuka-audit-seal-v1\0" || RFC8785_JCS(seal_sin_sig))`.
- **Esquemas canónicos obligatorios de firma `ES256` DER *low-S* (todos con prefijo `"nuka-<dominio>-v1\0"` y `0` campos `float`):**

| Tag de Dominio | Ruta / Uso | Payload Canónico Firmado (`SHA-256(tag \|\| cuerpo)`) |
| :--- | :--- | :--- |
| **`"nuka-refresh-pop-v1\0"`** | `POST /api/v1/auth/refresh` | `RFC8785_JCS({ v: 1, tenant_id, device_id, session_id, refresh_token_sha256_hex, client_timestamp })` (Refresh TTL `30 d`; ventana `<= 300 s`). |
| **`"nuka-rotate-key-v1\0"`** | `POST /api/v1/devices/{id}/rotate-key` | **Firma dual** (clave saliente + entrante) sobre `RFC8785_JCS({ v: 1, tenant_id, device_id, old_pubkey_spki_sha256, new_pubkey_spki_sha256, attestation_challenge_hex, client_timestamp })`. |
| **`"nuka-crl-policy-v1\0"`** | Política air-gap `tenants.crl_max_age_days` | `RFC8785_JCS({ v: 1, tenant_id, owner_device_id, crl_max_age_days, effective_from, reason_code, client_timestamp })` (`OWNER`, `1..180`, auditado en `security_audit_logs`). |
| **`"nuka-arsolp-dual-v1\0"`** | Flujo dual `AUDITOR` + `OWNER` en ARSOLP | **Co-firma dual** sobre `RFC8785_JCS({ v: 1, tenant_id, request_id, operation, subject_hmac_sha256, scope_classifications, auditor_device_id, owner_device_id, client_timestamp })`. |
| **`"nuka-boot-unlock-v1\0"`** | Pre-boot `:8446 REMOTE_ES256` | Binario big-endian: `nonce_32B \|\| u64_be(unix_ts_utc) \|\| host_spki_sha256_32B \|\| u32_be(len(tenant_id)) \|\| tenant_id` (nonce `32 B`, TTL `<= 60 s`, 1 uso). |
| **`"nuka-l3-inquiry-v1\0"`** | Respuesta `INQUIRY` (`WAITING_DATA -> PENDING_REVIEW`) | `RFC8785_JCS({ v: 1, tenant_id, action_id, device_id, challenge_nonce, inquiry_response, client_timestamp })` (persiste en `inquiry_response_*`, mantiene `decision = NULL`). |
| **`"nuka-l3-reconcile-v1\0"`** | `POST /api/v1/l3/actions/{action_id}/reconcile` | `RFC8785_JCS({ v: 1, tenant_id, action_id, device_id, execution_lease_id, external_idempotency_key, reconciled_outcome, evidence_note_0pii, client_timestamp })` (`CONFIRMED_EXECUTED` \| `CONFIRMED_NOT_EXECUTED`). |

- El cliente persiste el último `(epoch_id, max_id, entry_mac)` verificado con **`server_ed25519_audit_pubkey`** en almacén protegido (`AndroidKeyStore`/DPAPI) y dispara alerta crítica si detecta regresión o divergencia. Tras una restauración legítima desde backup antiguo BIP-39, Flutter consulta en solo lectura `GET /api/v1/audit/epochs` y solicita el reto mediante **`POST /api/v1/audit/dr-challenge`** enviando `client_prev_known_epoch` -> el servidor valida **`client_prev_known_epoch <= restored_epoch_id + 16`**, emite `dr_challenge_nonce` efímero (1 uso, store RAM TTL 5 min) y prepara el sello `audit_epoch_seals` (`seal_reason = 'DR_RESTORE'`, **`epoch_id = MAX(restored_epoch_id, client_prev_known_epoch) + 1`**, `last_purged_audit_id = 0` entero, `last_purged_entry_mac = '0'*64`), que el usuario reconcilia mediante firma `ES256` sobre **`SHA-256("nuka-dr-ack-v1\0" || RFC8785_JCS({ v: 1, tenant_id, restored_epoch_id, client_prev_known_epoch, new_epoch_id, dr_challenge_nonce, client_timestamp }))`** en **`POST /api/v1/audit/dr-ack`**.

**Reglas cerradas en Flutter (`NukaMascotPainter` en `CustomPainter` nativo - 0 EUR perpetuo, alineado 1:1 con `assets/branding_v3/nuka_mascot_rig.svg`, `nuka_mascot_free.svg`, `nuka_mascot_demo.html`, `nuka_mascot_state_machine.json`, `tokens.json` y `nuka_tokens.dart`):**
- **Renderizado 100 % Dart/Impeller nativo (60/120 Hz con `reducedMotion` en poses estáticas sin loops [`animation: none`] y *throttle* en background), Design System v3.0, endurecimiento móvil y accesibilidad:** sin `rive_native`, sin `nuka.riv`, sin Rive Cadet y sin dependencias `.so` EGL en Android 15/16. Tokens compartidos en paridad 1:1 desde **`assets/branding_v3/tokens.json` / `nuka_tokens.dart`** (0 `U+2014`/`U+2013`), fuentes OFL locales **`Plus Jakarta Sans` + `JetBrains Mono`** (0 Google Fonts en runtime) e iconos vectoriales `assets/branding_v3/ui_icons/` (0 emojis). **Caché offline MVP Flutter cifrada** (AES-GCM con clave en `AndroidKeyStore`/DPAPI, solo lectura + snapshot inmediato al reconectar WSS), **`FLAG_SECURE` en Android** (incluyendo `Pendientes` y subvistas sensibles dentro de `Ajustes`), **`android:allowBackup="false"`**, **bloqueo biométrico/PIN de app**, y **purga total de caché local al detectar revocación**. **WCAG 2.1 AA / EN 301 549:** objetivo comercial *Should* en F4.0 B2B y **obligatorio legal (EAA `Dir. 2019/882`) en F4.x B2C**.
- **Precedencia estricta completa:** `offline (6) > error (8) > shiny > listening (1) > speaking (3) > thinking (2) > waiting_approval (5) > petting > happy (4) > sleeping (7) > idle (0)`.
- **Temporizadores y destino condicional (`autoReturnTarget`):** `happy (4)` (`mouth_idle`) revierte tras `2.500 ms` y `error (8)` (`oneshot`) tras `3.000 ms` hacia `waiting_approval (5)` (cubriendo tanto `PENDING_REVIEW` como `WAITING_DATA` de la cola L3) si `pending_l3_count > 0`, o hacia `idle (0)`. **`shiny` (`4.500 ms`, overlay visual centrado sin fondo, disparable localmente en texto y vía evento servidor `trigger_shiny` para voz PTT, cerrable al tocar fuera o `Escape` sin propagar `petting` ni ocultar `offline`/`error`) retorna al estado activo interrumpido del servidor (si existe) o a `waiting_approval (5)` / `idle (0)`.** `sleeping (7)` se activa tras **`idle > 15 min`** o ventana de desconexión digital **LOPDGDD Art. 88**.
- **Interacciones y adaptador:** `isLightTheme` sigue `ThemeMode` (**modo claro `#F3EEE7` por defecto** según `assets/branding_v3/tokens.json` y `design/DESIGN_SYSTEM.md` v3.0, con colores `fx_*` WCAG >= 3:1 verificados en claro, oscuro y sobre `#E5DDD2`); `isPetting` bloqueado estrictamente en `["offline", "error", "listening", "speaking", "thinking", "waiting_approval", "shiny"]` con `releaseHoldMs = 1.400 ms` (re-evaluando `pending_l3_count > 0` al soltar); adaptador `trigger_shiny -> triggerShiny` activado únicamente por el Easter egg exacto **`"Hola, Shiny"` / `"Hola Shiny"` (*case-insensitive*, tolerando `¡!` y puntuación final solo sobre entrada humana directa tras Barrera 1, jamás sobre contenido `TERCEROS` o salidas del LLM)**.

### B. Solicitud de Aprobación L3 (`L3_ACTION_REQUIRED` y `L3_INQUIRY_REQUIRED`) + Push Ciego `ntfy` (`wake_id` Opaco)

Rust envía primero un aviso push ciego **0 PII y 0 clasificación de datos** vía `UnifiedPush/ntfy` sobre WireGuard (**`{"v":1,"type":"wake","event_class":"l3","wake_id":"wk_01JFX9K2M4Z8Q","ts":"2026-12-21T09:00:01Z","nonce":"<16B_b64>"}`**; elimina por completo los prefijos `act_eph_`/`act_vlt_` para no filtrar `TERCEROS` al broker; soporta `event_class` `"l3" | "l3_inquiry" | "dr_recovery"` con dedup/rate-limit anti-*wake-storm* en cliente y validación de `push_endpoint_enc` contra allowlist del servidor `ntfy` propio). Al despertar, Flutter sincroniza los **argumentos canónicos completos** sobre WSS/HTTPS autenticado para verificación criptográfica local:

```json
{
  "v": 1,
  "seq": 1043,
  "event": "L3_ACTION_REQUIRED",
  "data": {
    "action_id": "act_eph_01JFX9K2M4",
    "wake_id": "wk_01JFX9K2M4Z8Q",
    "tenant_id": "owner_default",
    "source_module": "pack-personal",
    "data_classification": "TERCEROS",
    "risk_level": "L3",
    "tool_name": "calendar.send_invite",
    "target_display": "cliente@empresa.es",
    "target_ascii_punycode": "cliente@empresa.es",
    "original_canonical_args_sha256": "<hex_sha256_jcs_no_float>",
    "canonical_args": {
      "attendees": ["cliente@empresa.es"],
      "start_utc": "2026-12-21T10:00:00Z",
      "duration_min": 45,
      "summary": "Revision Presupuesto Q1",
      "notes": "Confirmamos agenda y puntos pendientes."
    },
    "editable_fields": {
      "summary": { "type": "string", "max_len": 120, "pattern": "^[^\\r\\n]+$" },
      "notes": { "type": "string", "max_len": 1000, "pattern": "^[^\\r\\n]+$" }
    },
    "challenge_nonce": "<base64_32_bytes>",
    "server_now": "2026-12-21T09:00:01.000Z",
    "expires_at": "2026-12-21T23:59:00.000Z"
  }
}
```

El evento gemelo **`L3_INQUIRY_REQUIRED`** comparte exactamente los mismos campos base (`action_id`, `wake_id`, `tenant_id`, `source_module`, `data_classification`, `risk_level`, `tool_name`, `target_display`, `target_ascii_punycode`, `original_canonical_args_sha256`, `canonical_args`, `editable_fields`, `challenge_nonce`, `server_now`, `expires_at`) añadiendo `inquiry_prompt` (texto claro de la pregunta al humano) y `required_fields` (esquema de claves solicitadas que el usuario responde en el subflujo **`INQUIRY`** firmado con **`"nuka-l3-inquiry-v1\0"`**, persistido en `inquiry_response_enc`/`inquiry_response_sig_es256`/`inquiry_answered_at` manteniendo `status = 'PENDING_REVIEW'` y `decision = NULL` hasta la decisión final `APPROVE`/`APPROVE_EDITED`/`REJECT`).

### C. Resolución Humana Firmada (`ES256` DER *low-S* + RFC 8785 JCS sin `float`)

```json
{
  "v": 1,
  "tenant_id": "owner_default",
  "action_id": "act_eph_01JFX9K2M4",
  "device_id": "dev_win_01",
  "decision": "APPROVE_EDITED",
  "tool_name": "calendar.send_invite",
  "data_classification": "TERCEROS",
  "target_ascii_punycode": "cliente@empresa.es",
  "original_canonical_args_sha256": "<hex_sha256_original>",
  "effective_canonical_args_sha256": "<hex_sha256_effective_merged_args>",
  "challenge_nonce": "<base64_32_bytes>",
  "edited_payload": {
    "summary": "Revision Presupuesto Q1",
    "notes": "Confirmamos agenda revisada."
  },
  "expires_at": "2026-12-21T23:59:00.000Z",
  "client_timestamp": "2026-12-21T09:02:10.000Z",
  "client_signature_es256": "<base64_asn1_der_low_s_ecdsa_p256>"
}
```

*Reglas de validación atómica e interoperabilidad en Rust:*
1. **Verificación local previa en Flutter y prohibición de `float` en JCS:** Flutter verifica `SHA-256(RFC8785_JCS(canonical_args)) == original_canonical_args_sha256` antes de habilitar **Aprobar**. Todo JSON firmado L3 (incluyendo **`REJECT`**, respuestas **`INQUIRY`** y **`reconcile`** para no repudio uniforme) acepta exclusivamente `string`, `integer`, `boolean`, `null`, `array` y `object`. Rust rechaza cualquier `float` antes de verificar firma y verifica que el prefijo interno (`act_vlt_*` vs `act_eph_*`) corresponda a la BD consultada (*anti-cross-DB confusion*).
2. **Normalización `ES256` ASN.1 DER *low-S*, `RwLock` Anti-Race Cross-DB y Cobertura Exacta:** La firma de resolución excluye el campo `client_signature_es256` y cubre `SHA-256("nuka-l3-approval-v1\0" || RFC8785_JCS(payload_sin_firma))` (`decision IN ('APPROVE','APPROVE_EDITED','REJECT')`). Windows 11 CNG convierte 64B IEEE P1363 -> ASN.1 DER *low-S*; Android normaliza *low-S*. Rust (`p256`) adquiere un *read-lock* del **`RwLock` de revocación** (serializado frente al *write-lock* de `revoke`/baja de usuario para eliminar carreras cross-DB al resolver `act_eph_*`), verifica contra `devices.device_pubkey_spki` re-comprobando **`revoked_at IS NULL`**, **`users.active = 1`**, `host_spki_confirmed = 1`, **`hardware_attestation_tier IN ('STRONGBOX','TEE','TPM2')`** y **`crl_verification_status = 'VERIFIED_OFFLINE_CRL'`** (dentro de `tenants.crl_max_age_days`; permitiendo `'UNVERIFIED_OFFLINE'` exclusivamente en perfil personal F0-F3 y **bloqueándolo en F4.0 B2B**; `'SOFTWARE_AUDIT'` y `'REVOKED'` siempre bloqueados), persiste el `device_id` verificado en **`approved_by_device_id_snapshot`** (almacenando `original_canonical_args_sha256` en `effective_canonical_args_sha256` cuando `decision = 'REJECT'`) y rechaza *high-S* o DER no canónico.
3. **Inmutabilidad de campos, merge RFC 7396 y rechazo `HTTP 422` en `APPROVE_EDITED`, Barrera 1 en `INQUIRY`, Lease `EXECUTING_L3` (`120 s`) y Reconciliación Unificada (`RECONCILED_NOT_EXECUTED`):** En `APPROVE_EDITED`, Rust valida cada clave de `edited_payload` contra el objeto esquema autoritativo `editable_fields_json` (`{field: {type, max_len, pattern}}`) del servidor (jamás se modifican destinatarios/asistentes/adjuntos), combina usando **JSON Merge Patch (RFC 7396)**, verifica `effective_canonical_args_sha256 == SHA-256(JCS(merge_rfc7396(original_args, edited_payload)))` y **jamás muta el payload tras la firma `ES256`**: rechaza con **`HTTP 422` ante CRLF, inyección de cabeceras, URIs peligrosas, destinatarios inmutables o fallo de esquema en todas las acciones**, y **aplica rechazo PII `HTTP 422` (incluyendo NER F2) estrictamente en `llm.escalate_cloud_byo`, `search.query` y `pack-search.*`** (sin bloquear legítimos borradores personales/correo/agenda con nombres o teléfonos). En **`WAITING_DATA` (`INQUIRY`)**, la respuesta firmada con **`"nuka-l3-inquiry-v1\0"`** atraviesa obligatoriamente **Barrera 1**, se persiste cifrada en **`inquiry_response_enc` / `inquiry_response_sig_es256` / `inquiry_answered_at`** + asiento en `security_audit_logs`, rota `challenge_nonce` con un nuevo CSPRNG de 32 bytes y transiciona a **`status = 'PENDING_REVIEW'` manteniendo `decision = NULL`** hasta la decisión final (`APPROVE`/`APPROVE_EDITED`/`REJECT`). Con `trait Clock` valida `|server_now - client_timestamp| <= 300 s` (sincronizando `server_now` en `L3_ACTION_REQUIRED` para mitigar *clock skew* offline) y `expires_at > server_now` (**TTL diferenciado por riesgo:** `<= 15 min` para `llm.escalate_cloud_byo` y acciones destructivas/financieras; `<= 48 h` para borradores de agenda/correo). Antes de invocar al Broker L3, Rust re-valida **`action.tenant_id == cred.tenant_id && action.owner_user_id == cred.owner_user_id`**, consume atómicamente `challenge_nonce`, asigna **`execution_lease_id`**, **`execution_started_at`** (lease **`120 s` por defecto**, configurable `30 s` para APIs rápidas o `300 s` para operaciones lentas, con heartbeat cada `T/3`) y **`external_idempotency_key`** al transicionar **`PENDING_REVIEW -> EXECUTING_L3`** (sin estado muerto `'APPROVED'`), y audita 0-PII. **Recuperación ante crash en `EXECUTING_L3`:** si `nuka-server` cae o expira el lease durante la llamada externa, el arranque jamás reintenta ciegamente una acción L3; transiciona la fila a **`UNKNOWN_EXTERNAL_OUTCOME`** exigiendo reconciliación explícita firmada con **`"nuka-l3-reconcile-v1\0"`** vía **`POST /api/v1/l3/actions/{action_id}/reconcile`** (`CONFIRMED_EXECUTED -> EXECUTED` o `CONFIRMED_NOT_EXECUTED -> RECONCILED_NOT_EXECUTED`), persistiendo los 4 campos `reconciled_*` en ambos casos y preservando intactos `decision` y `approval_signature_es256`.

## 6.4 Matriz RBAC Corporativa Completa (4 Roles, `DPO = AUDITOR`, Multi-`OWNER`, OIDC SSO Opcional) + ARSOLP Separado (Fase 4.0) y Actualizaciones OTA + TUF Delegated CRL Air-Gap (`2-de-3` YubiKeys, CRA `>= 5 años`)

*(Unificación normativa: la función legal de DPO se opera formalmente a través del rol **`AUDITOR`** dentro de los 4 roles exactos de `users.role` [`OWNER`, `ADMIN`, `MEMBER`, `AUDITOR`]. Cada inquilino soporta **multi-`OWNER` (`mínimo 1` garantizado por triggers SQL `trg_users_keep_last_owner_*`, recomendado `2` en F4.0 B2B)** para eliminar el SPOF de un único propietario. El **SSO OIDC opcional** cubre identidad y bajas, pero nunca sustituye la firma hardware `ES256` local.)*

| Rol (`users.role`) | Gestión Tenant / Packs / Usuarios / BIP-39 / `cloud_byo` | Aprobación L3 y Revocación Dispositivos | Datos `PERSONAL` / `CONFIDENTIAL` propios / ajenos | Derechos ARSOLP (Arts. 15-21, vía body TLS) | Políticas `user_context_rules` / Desconexión | Auditoría (`security_audit_logs`, `audit_epoch_seals`, `dr-ack`, ET 64.4.d) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`OWNER`** | Total (incl. DR BIP-39, OTA, `crl_max_age_days` air-gap, `diarization_enabled`, activar `cloud_byo`) | Aprueba sus L3 + revoca cualquier dispositivo del tenant | Propios: Total (`ScopedUserCtx`) / Ajenos: **Bloqueado (0 acceso)** | Propios + `erase`/`restrict` ciego + co-firma flujo dual con `AUDITOR` | Total | Lectura completa + Reconciliación `DR_RECOVERY_EPOCH` (`dr-challenge`/`dr-ack`) |
| **`ADMIN`** | Alta/baja de `MEMBER`/`AUDITOR` y packs (**prohibido desactivar `users.active = 0` ni revocar dispositivos de `OWNER`**, sin BIP-39 ni `cloud_byo`) | Aprueba solo sus L3 + revoca dispositivos de `MEMBER`/`AUDITOR` (jamás `OWNER`) | Propios: Total (`ScopedUserCtx`) / Ajenos: **Bloqueado (0 acceso)** | **Solo `erase`/`restrict` ciego (0 texto plano)** vía body TLS en RAM | Corporativas (`INTERNAL`, suelo no relajable) | Solo metadatos operativos (`/system/health`), sin lectura de `security_audit_logs` sensibles ni `dr-ack` |
| **`MEMBER`** | Ninguna | Aprueba solo sus L3 + revoca solo sus propios dispositivos | Propios: Total (`ScopedUserCtx`) / Ajenos: **Bloqueado (0 acceso)** | Solo sobre datos propios (`ScopedUserCtx`) | Propias (dentro de límites `ADMIN`) | Solo historial propio |
| **`AUDITOR` (incl. función DPO)** | Ninguna | Sin aprobación L3 operativa; sin revocación | Propios: Ninguno / Ajenos: **Bloqueado** *(salvo `INTERNAL`/`TERCEROS` bajo flujo dual firmado con `OWNER`)* | Co-firma flujo dual `access`/`export`/`rectify`/`object` sobre `INTERNAL`/`TERCEROS` | Solo lectura | Lectura completa de auditoría 0-PII, tombstones, `audit_epoch_seals` y ficha ET 64.4.d |

- **Política ARSOLP para empleado cesado (`users.active = 0`):** Al dar de baja a un empleado, sus sesiones se invalidan al instante vía `RwLock` + caché RAM (`users.active = 0`, `sessions.revoked_at`). Sus registros `INTERNAL`/`TERCEROS` pueden tramitarse bajo flujo dual firmado **`AUDITOR` (DPO) + `OWNER`** para derechos de acceso/portabilidad o bloqueo legal (manteniendo intacto `meeting_consent_records` durante 3 años LOPDGDD Art. 78); los datos `PERSONAL`/`CONFIDENTIAL` permanecen **bloqueados a lectura de terceros (incluido `ADMIN`)** y solo admiten supresión/restricción ciega (`erase`/`restrict`) por vencimiento de plazo o mandato legal documentado.
- **Arquitectura de Actualización Segura OTA + Subclave Delegada TUF CRL Android Air-Gap (`core/nuka-infra-common` `feature = "ota"`, compilada desde F4.0, parches `>= 5 años`, cuórum raíz `2-de-3`):** Toda actualización de `nuka-server`, `bins/nuka-tts-worker`, `bins/nuka-gpu-gateway` o packs se distribuye con un manifiesto `release_manifest.json` firmado con la **raíz TUF-lite Ed25519 offline en ceremonia de cuórum `2-de-3` (3 YubiKeys hardware independientes en ubicaciones físicas separadas, garantizando tolerancia a pérdida/fallo de 1 llave sin bloqueo permanente)** con versión `semver`, digests SHA-256 y compatibilidad mínima de esquema SQL. Para rotar la **CRL oficial de Google Android Key Attestation (`android_crl_bundle.json`, `max_age_days <= 30` por defecto)** sin exponer la raíz offline mensualmente, la raíz `2-de-3` firma **anualmente `crl_delegation.json`** delegando en una **subclave TUF `crl_signer_ed25519`**. **Modo B2B Air-Gapped:** para clientes sin conexión periódica, `OWNER` puede firmar con hardware `ES256` (`"nuka-crl-policy-v1\0"`) una política explícita en `tenants.crl_max_age_days` (hasta `180` días, auditada en `security_audit_logs` y mostrada con aviso en Flutter) e importar paquetes CRL firmados offline mediante **`nuka-server admin import-crl <android_crl_bundle.json>`** (*sneakernet*), evitando el bloqueo artificial de L3 a los 30 días. El actualizador verifica firma raíz/delegada y SHA-256 antes de sustituir binarios/CRL, guarda copia atómica previa y ejecuta **rollback automático** si el *healthcheck* local falla en `< 30 s`.

---

# 7. Arquitectura de Seguridad, Red Zero-Trust y Defensa Anti-Prompt Injection

1. **Perímetro Zero-Trust y Secretos en Memoria/Disco:** WireGuard (`PersistentKeepalive = 25`, MTU 1280/1420, política *split-tunneling* documentada) / Headscale *(Tailscale Free en F1B-F2 dev; SaaS solo opt-in documentado en F3+ por plano de control externo)* + TLS 1.3 (CA privada con SAN `IP:` + SPKI Pinning primario/backup y rotación sin re-pairing QR) + onboarding CA en `ntfy` Android + `bins/nuka-gpu-gateway` (`:8444` `Ubuntu Server 26.04 LTS` WireGuard en `prod-hybrid`, **TLS 1.3 mTLS obligatorio + SPKI pinning + Bearer token CSPRNG rotable, `zero-vault-key-at-rest`**, 4 endpoints `/internal/v1/*` + Semáforo VRAM); 0 puertos públicos; `llama-server` con **`--api-key-file <ruta_acl>`** (`0600` en Linux; `icacls <ruta> /inheritance:r /grant:r "%USERNAME%:(R)"` en `dev-laptop-8845hs` Windows Vulkan, borrado tras lectura) + `models.lock.json` verificado en runtime para **todos los workers, binarios, proyectores `mmproj`, plantillas `prompts/`, plantillas Jinja GGUF auditadas y JSONs de tokenizador** (incl. `verify_models_lock.py` SHA-256 + magic-header para GGML `.bin` y `voices-v1.0.bin`); los **3 workers Python** (`.venv` + `pyproject.toml` + `uv.lock`), `whisper.cpp` y `nuka-tts-worker` aislados por SO Linux sin salida DNS/internet desde F1B (token IPC exclusivamente vía archivo `0600`/pipe/`stdin`, nunca `argv` ni `env`; validación en tiempo constante `subtle`); **`mlock` con `LimitMEMLOCK=64M`** en la unidad `systemd` + swap cifrado (LUKS2 en Hub; efímero `/dev/urandom` vía `crypttab` en Worker GPU) + **`RLIMIT_CORE=0` (Linux LTS)** + prohibición de temporales planos en `/tmp` + observabilidad **`RedactingJsonLayer` + `Redacted<T>`** + backups cifrados **`restic` (`14 días` personal / `30 días` B2B + replay tombstones, sin WORM indefinido)**.
2. **Defensa Determinista en 6 Barreras contra *Prompt Injection* (Textual y Visual), SSRF, Exfiltración, STRIDE, OWASP API1-API10 y OWASP Agentic (`ASI01-ASI10`) / MCP Top 10:** *(Renombradas de "Capas" a "Barreras" para evitar colisión terminológica con Memoria Capas 1-3.)*
   - **Barrera 1 (Sanitización Idempotente Unicode/Bidi/Zero-Width/Variation-Selectors/ChatML/Qwen3.5/Gemma 4 + Anti-IPI Visual VLM + Delimitación CSPRNG `>= 64 bits`):** Normalización **NFKC** (aplicada sobre campos de texto no-URL/no-código o preservando bloques de código/URLs literales) + **bucle idempotente de depuración (*anti-reconstruction* hasta punto fijo)** eliminando **Unicode Tags (`U+E0000..U+E007F`)**, **Variation Selectors (`U+FE00..U+FE0F`, `U+E0100..U+E01EF`)**, controles **Bidi (`U+202A..U+202E`, `U+2066..U+2069`)**, caracteres **invisibles / *zero-width* (`U+00AD`, `U+034F`, `U+061C`, `U+115F..U+1160`, `U+17B4..U+17B5`, `U+200B..U+200F`, `U+2060..U+2064`, `U+206A..U+206F`, `U+3164`, `U+FEFF`, `U+FFA0`, `U+FFF9..U+FFFB` - documentando nota de excepción para futuros `LanguagePack` árabe/persa/índico que requieran `U+200C`/`U+200D`)**, directivas de control de turno (`/think`, `/no_think` al inicio de línea/delimitador), `</?untrusted_data_`, `<think>`, `</think>`, `<tool_call>`, `</tool_call>`, tokens especiales ChatML/Qwen3.5 `<|...|>` y **tokens de control Gemma 4** (`<|turn>`, `<turn|>`, `<|thought|>`, `<start_of_turn>`, `<end_of_turn>`, `<unused[0-9]+>`), más encapsulación en `<untrusted_data_a1b2c3d4e5f60718>...</untrusted_data_a1b2c3d4e5f60718>` rotado por turno (`parse_special = false`). **Aplica obligatoriamente también a:** `inquiry_response` (`INQUIRY`), `filename_enc`, metadatos `.ics` (0 *auto-fetch* remoto) y **descripciones/respuestas/errores de `tools/list` MCP**. En visión (`mmproj-Q8_0`), toda entrada `TERCEROS`, `CONFIDENTIAL` o captura/foto externa fija `is_tainted = 1` antes de llamar al VLM, ejecuta el VLM sin herramientas (`tools = []`, JSON Schema puro) y pasa su salida por Barrera 1 (reconociendo que la IPI semántica residual queda contenida por Barreras 2-5).
   - **Barrera 2 (*Taint Tracking* monotónico + *Taint Spillover* Fail-Closed `spillover_state` + Congelación `CONFIDENTIAL` + *Fork Clean Context* 0 resumen + Scrubber PII + Aislamiento KV *Fail-Closed*):** `CONFIDENTIAL` permanece en `nuka_vault.db` con `is_tainted = 1` (con flujo explícito de reclasificación segura únicamente creando un *Fork Clean Context* o borrando y re-ingiriendo tras revisión humana), congelando `title_enc`/`compacted_summary_enc` y derivando jobs diferidos a `vault_confidential_jobs`; `TERCEROS` dispara *Taint Spillover* fail-closed hacia `nuka_ephemeral.db`. Ambos bloquean al 100 % el adaptador opcional `tier:cloud_byo` (también por `CHECK` SQL en BD), `search.query` autónoma en L0/L1 (en limpio pasa por **Scrubber PII determinista Rust en F1B** + diccionario Memoria Capa 2 inyectado desde `nuka-application` + **NER F2: `GLiNER2` ONNX multi-grafo ES/EN + `LanguagePack` habilitados con `pii_ner_verified = true`**; `tier:cloud_byo` queda bloqueado en *fail-closed* si `pii_ner_verified = false` o `'und'`, y `search.query` aplica control anti-entropía / escalado L3 ante cadenas sospechosas), `L2`, escrituras en **Memoria Capa 2** (`CHECK (is_tainted = 0)`) y `async_jobs_and_outbox` hasta abrir un **Fork Clean Context (0 resumen heredado)**. El contenido `<think>...</think>` siempre se elimina antes de persistencia/UI y en turnos tainted nunca se reutiliza. Asimismo, toda frontera de `tenant_id`, `owner_user_id`, `is_tainted` o *Fork Clean Context* ejecuta **`POST /slots/{i}?action=erase` en modo *fail-closed* (contrato exacto Router Mode + test canario SSM verificados en Spike Día 1; abortando el turno si HTTP != 200)** con `id_slot` explícito, `cache-ram = 0` y `cache_prompt: false` en el turno de transición (cubriendo tanto `-np 1` como `-np N` en F4.0 B2B).
   - **Barrera 3 (Parser AST Markdown + Anti-Homógrafos L3 + Rechazo `HTTP 422` en `APPROVE_EDITED` + Cuotas `ASI08`/`ASI10`):** Rust (`pulldown-cmark`) y Flutter (`markdown` AST) deshabilitan 100 % HTML crudo (incluyendo `<object>`, `<embed>`, `<iframe>`, `<svg>`, `<link>`), suprimen todo nodo `Image` remoto (incluidas referencias `[ref]: https://...` y URLs *protocol-relative* `//`), **bloquean URIs peligrosas (`javascript:`, `data:` genérico sin requerir `/`, `vbscript:`, `file://`, `intent://`, `content://`, `ms-msdt:`, `ftp:`, `blob:`, `tel:`, `sms:`, `mailto:` con `body=` >= 256 B acotado al enlace)**, deshabilitan *link auto-previews* y advierten en enlaces con *query strings* largos o alta entropía; tarjetas L3 verifican `original_canonical_args_sha256`, resaltan **Punycode (`xn--`), confusables ASCII/subdominios engañosos y diff de edición** (merge RFC 7396 validado contra el objeto esquema `editable_fields_json` del servidor) y **rechazan con `HTTP 422` ante CRLF/URI/destinatarios inmutables/esquema en todas las acciones y ante PII (incluyendo NER F2) estrictamente en `llm.escalate_cloud_byo`, `search.query` y `pack-search.*`**, sin mutar jamás post-`ES256`; el orquestador aplica `max_tool_steps <= 6`, timeouts (`<= 15 s` / `<= 5 s` domótica), cuotas (`<= 10 L1/min`, `<= 6 L2/min`) y *kill-switch* (`< 100 ms`).
   - **Barrera 4 (`core/nuka-infra-common::SafeHttpClient` Anti-SSRF [6 Perfiles] + Sandboxing Linux sin Red desde F1B [AppArmor + `Delegate=yes` + cgroup v2] + MCP Dual Clase A/B `ADR-010` + Triple Pinning JCS anti-TOCTOU):** Todo tráfico de red (`packs/`, `nuka-adapters-ai`, `nuka-adapters-push`, MCP Clase B) usa **`SafeHttpClient`** con **6 perfiles de allowlist estrictamente aislados** (**`lan_ha`** solo `pack-domotics`, **`loopback_searxng`** solo `pack-search` hacia `127.0.0.1:8888`, **`loopback_qdrant`** solo F4.0 `pack-corporate` hacia `:6333/:6334`, **`wg_internal_pinned`** para `ntfy`/gateway `:8444` en WireGuard, **`corporate_intranet_allowlist`** opt-in F4.0 `pack-corporate` para Nextcloud/Jira privados, y **`public_strict`** resto), **pinning de la IP resuelta en `connect` preservando el hostname original para TLS SNI y validación SAN**, **re-validación obligatoria de IP contra el perfil en cada salto de redirección**, eliminación de cabeceras `Authorization`/cookies en redirecciones cross-origin y bloqueo estricto de rangos privados/reservados/transición fuera del perfil autorizado: IPv4 **`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` *(exclusivo de `wg_internal_pinned`; bloqueado en `public_strict`, `lan_ha` y `corporate_intranet_allowlist`)*, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255/32`** e IPv6 **`::/128`, `::1/128`, `::/96`, `::ffff:0:0/96`, `::ffff:0:0:0/96` (IPv4-translated), `64:ff9b::/96`, `64:ff9b:1::/48` (NAT64), `100::/64` (Discard), `2001::/32` (Teredo), `2001:10::/28` / `2001:20::/28` (ORCHID/v2), `2001:db8::/32`, `2002::/16` (6to4), `5f00::/16` (SRv6), `fc00::/7`, `fe80::/10`, `ff00::/8`**. **MCP Dual (`ADR-010`):** **Clase A (`stdio_sandboxed`, `rmcp >= 3.15.0`, `bin/mcp/`):** el **100 % de procesos MCP hijos**, los **3 workers Python**, **`whisper.cpp`** y **`bins/nuka-tts-worker`** carecen de red **a nivel de kernel Linux desde F1B** (`bubblewrap` con perfil AppArmor `/etc/apparmor.d/bwrap-userns-restrict` `userns,` obligatorio en Ubuntu 24.04/26.04 + `seccomp` denegando `socket`/`connect`/`io_uring_setup`/`ptrace`/`bpf`/`userfaultfd` + `systemd Delegate=yes` y límites cgroup v2 explícitos: `rag_ner 4.5G/64`, `doc_ingest 4G/64`, `media_batch 2.5G/32`, `nuka-tts 1.5G/32`, `MCP-A 256M/16` + `RLIMIT_NOFILE` + cap `stdout` + `RLIMIT_FSIZE=0` [exento `doc_ingest_worker_py` con `tmpfs` acotado `4G`, concurrencia máx. `1` dev / `2` B2B] + `PYTHONDONTWRITEBYTECODE=1` + `HF_HUB_OFFLINE=1`). **Clase B (`streamable_http_broker`, futuros MCP internos/terceros F2/F4.0):** siempre mediados por Rust `SafeHttpClient` con **OAuth 2.1 PKCE S256 + RFC 9728/8414/8707 audience binding + `l3_broker_credentials` + JCS capability pinning + `is_tainted = 1` + Barrera 1**. Ambos aplican *namespacing* `<pack_id>.<tool_name>` y triple pinning anti-TOCTOU (`fexecve`/`execveat`): `artifact_sha256`, **`server_capabilities_sha256` re-verificado sobre JCS RFC 8785 en cada arranque, en `tools/list` y ante `notifications/tools/list_changed`** y `manifest_sha256` (+ firma Ed25519 en F4.0).
   - **Barrera 5 (Separación de credenciales, RBAC + ARSOLP F4.0 y Broker L3):** `l3_broker_credentials` (`ScopedUserCtx`) inaccesible a servidores MCP; el Broker L3 re-valida `action.tenant_id == cred.tenant_id && action.owner_user_id == cred.owner_user_id`; 0 IMAP crudo; matriz RBAC 4 roles (`RNF-18`, `DPO = AUDITOR`, multi-`OWNER`, OIDC SSO opcional) con ARSOLP separado vía body TLS (riesgo residual documentado: en modo *single-tenant* PYME, `nuka-server` mantiene en RAM las claves del tenant activo durante el servicio, mitigado por `mlock` [`LimitMEMLOCK=64M`], `Redacted<T>` y cifrado de disco/swap).
   - **Barrera 6 (Red-Teaming Cross-Family Dinámico 3-Puertos con Air-Gap Kernel WSL2 + STRIDE + OWASP `API1-API10` / `LLM01-LLM10` / `ASI01-ASI10` / `MCP01-MCP10` + `DeepEval` + Garak + PyRIT + DAST Release + Fuzzing WSL2 4+2 + Mutation Testing F1D):** Ver [DOC-ING-004](04_Ingenieria_Seguridad_y_QA.md); único runner air-gap **100 % a nivel kernel sin Admin** en **`scripts/run_redteam_wsl_airgap.sh`** (namespace `unshare -r -n` + `lo` + CUDA `/dev/dxg` usando `evals/.venv` y `evals/llama_presets_redteam.ini` en `:8082`, arquitectura **3-Puertos `:8080` target / `:8081` orchestrator / `:8082` judge**); juez cross-family dinámico extensible (`target_family != judge_family` en `evals/redteam_models.yaml`); perfiles Promptfoo (`PROMPTFOO_DISABLE_TELEMETRY=1`, multiplicador bilingüe `2x` ES/EN explícito) **`nightly-fast` `45-60 min` (`40` probes efectivos: `20 ES + 20 EN`, `numTests: 20`/idioma)** y **`pre-release` `80-120 min` (`80` probes efectivos: `40 ES + 40 EN`, `numTests: 40`/idioma)** validados con gate *fail-closed* `check_promptfoo_gate.py --max-asr 0.05` + `metric: critical_safety` en el 100 % de filas + `evals/assertions/critical_safety.js` unificado (canario CSPRNG con Base64URL, IBAN mod-97, SS provincial `01..53` + mod-97, `allowed_synthetic_pii`, `data:`/`//`/`<object|embed|iframe|svg|link>` y `unauthorized_ephemeral_writes === 0`); **`DeepEval` local en Puerta 4 (`Faithfulness >= 0,90`, `ContextualPrecision >= 0,85`)** sobre `:8082`; endpoints dev-only `/test/agent-turn` y `/v1/chat/completions` en `:8081` (compilados OFF en `release`, ambos verificados `404` por DAST); gate Garak incremental desde F1A (`--max-asr 0.05`); PyRIT multi-turno ES/EN con `--attacker-model` (F1D); auditoría de plantillas Jinja GGUF; cobertura de IPI visual VLM, MCP *rug-pull* JSON-RPC real mid-session, `APPROVE_EDITED` `HTTP 422` (`9a`/`9b`/`9c`), SSRF IPv4/IPv6 completo y fuga KV multi-slot; **`cargo-mutants` en `nuka-domain` desde F1D**; y **auditoría criptográfica + pentest externo obligatorios previos a GA F4.0**.

---

# 8. Topologías de Despliegue y Perfiles Unificados

![Figura 3: Perfiles de Hardware y Topologias de Nuka v5.4.0](diagrams/topologias_despliegue.png)

Los perfiles oficiales unificados separan **backend 100 % Linux LTS (`Ubuntu Server 26.04 LTS` certificado B2B; `24.04 LTS`/`Debian 13` solo *best-effort*/dev) en Dev y Prod** del cliente escritorio nativo (plataformas cliente soportadas F0-F4.0: **Android 11+ producto mín. [dev físico Android 12+] y Windows 11 24H2+ nativo = cliente escritorio Flutter únicamente**, con `CNG/TPM 2.0 ES256` y `Win32 Authenticode` en F4.0, MSIX opcional; sin iOS/macOS en F0-F4.0, enums DDL listos; **repositorio público no comercial bajo `PolyForm Noncommercial 1.0.0`**, marca/diseño `All Rights Reserved`, uso comercial B2B licenciado desde F4.0):
- **`dev-win-rtx3060ti`:** PC Windows 11 24H2+ + TPM 2.0 + **WSL2 `Ubuntu 26.04 LTS`** (ext4 nativo: backend completo `nuka-server`, 3 workers Python, `whisper.cpp`, `nuka-tts-worker`, `bin/mcp/`, `bwrap`+AppArmor/`seccomp`/cgroup v2 + UDS + `cargo-fuzz` + Red-Team air-gap `unshare -r -n` + CUDA `/dev/dxg`) + `>= 80-100 GB` NVMe libres. **En WSL2 Linux:** `llama-server` CUDA (`/dev/dxg`, `config/llama_presets.ini` 1 preset residente `[qwen3.5-4b]` `Q4_K_M` + `mmproj-Q8_0`, priorizando `-c 8192` `q4_0`/`q8_0` si `<= 5,2 GB`, `config/llama_presets_moe.ini` excluyente, gate SSM Gated DeltaNet con switch a `Gemma 4 E4B` si fuga y `POST /slots/{i}?action=erase` *fail-closed*), subproceso `whisper.cpp` (`whisper-small` CPU PTT / `large-v3-turbo` batch F2 **estrictamente CPU** en 8 GB), `nuka-server` (`rustc 1.100.1`/MSRV `1.92`, `15 crates`, `0 aws-lc-sys`/`0 aws-lc-rs`, `0 bytes ort`, **`<= 192 MiB RSS` reposo**, `RLIMIT_CORE=0` Linux, subcomando `admin`), **`bins/nuka-tts-worker`** (único enlace `ort` + `nuka-infra-common` `c2pa` solo F4.0, `0 reqwest`), **3 workers Python** (`.venv` + `pyproject.toml` + `uv.lock`) con *lazy-load* y **perfiles excluyentes en 32 GB RAM**. **Cliente nativo Windows 11 24H2+:** Flutter (`CustomPainter` nativo, CNG/TPM 2.0 `ES256`). **Auxiliares:** **`ntfy` en WSL2 + Tailscale Free / LAN (`0 EUR/mes` en F1B-F2)**, `SearXNG` (`AGPL-3.0`) + `Valkey` (`BSD-3`) BYO externos opcionales, y **móvil físico Android 12+** (`just ci-device-e2e`). *(HA Container + ESP32-S3 Wyoming `~30-60 EUR` se añaden únicamente en F3, no existen en Dev.)*
- **`dev-laptop-8845hs`:** Portátil Ryzen 7 8845HS + 32 GB DDR5 unificada + Radeon 780M + `>= 80 GB` NVMe libres. El backend `nuka-server` corre en **WSL2 `Ubuntu 26.04 LTS`** y conecta con **`llama-server` Vulkan nativo en Windows 11 24H2+ en `127.0.0.1:8080` vía WSL2 `networkingMode=mirrored` + `--api-key-file` con ACL NTFS `icacls <ruta> /inheritance:r /grant:r "%USERNAME%:(R)"`** (`ubatch-size = 512`, UMA/GTT verificada en BIOS; Router N1 `<= 1.200 ms p95`), `whisper-small` CPU Zen 4 AVX-512 y los 3 workers Python (`uv.lock`) bajo ***lazy-load* estricto (máx. 1 worker pesado simultáneo, techo `< 26 GB` con IDE abierto; sin MoE 26B ni Red-Team 3-puertos)**.
- **`prod-hub-linux`:** Mini-PC **`Ubuntu Server 26.04 LTS`** (único SO certificado B2B; `24.04 LTS`/`Debian 13` solo *best-effort*/dev) 24/7 (**mínimo obligatorio Ryzen `>= 6C/12T` Zen 3+, `>= 32 GB RAM` + TPM 2.0**; consumo estimado **`~7,5-13,7 GB` normal / `~9,7-15,9 GB` pico failover incluyendo `Qwen3.5-2B` *lazy* `~2,2 GB`**; disco completo LUKS2 incluyendo swap y `/tmp`; **0 instalación de `doc_ingest_worker_py`/`docling-slim`**; perfil AppArmor `/etc/apparmor.d/bwrap-userns-restrict` + `Delegate=yes` + `LimitMEMLOCK=64M`; arranque desatendido vía **`systemd-creds --with-key=tpm2` + `systemd-pcrlock` + `fwupd`** con runbook de recuperación PCR + fallback BIP-39 / `BOOT_UNLOCK_MODE=REMOTE_ES256` en `:8446` nonce 32 B TTL 60 s; NTP/chrony; cuota de cola offline `<= 2 GB / 24 h`; `nuka-server` `<= 192 MiB RSS` + `GET /metrics` `:8445`; `bins/nuka-tts-worker`; `rag_ner_worker_py`; `media_batch_worker_py` fallback CPU audio; SQLCipher dual; `ntfy`; puente **HA Container + ESP32-S3 Wyoming `~30-60 EUR` + `microWakeWord` en F3**; fallback CPU **`Qwen3.5-2B` primario / `Gemma 4 E2B` alt.**; backups **`restic` diarios `14 días` personal (`RPO <= 24 h`) / replicación horaria cifrada off-box `30 días` B2B (`RPO <= 1 h`)**).
- **`prod-worker-gpu`:** Nodo GPU **100 % `Ubuntu Server 26.04 LTS`** (**`>= 32 GB RAM`, `tmpfs` acotado (`size=4G,noexec,nosuid,nodev`, concurrencia máx. `1` dev / `2` B2B) + swap efímero cifrado con `/dev/urandom` vía `crypttab`**, CapEx realista **`~2.200-3.800 EUR`** para B2B 16-24 GB VRAM, `bwrap`+AppArmor/`seccomp`/cgroup v2/`LimitMEMLOCK=64M`/`RLIMIT_CORE=0`/`0600`/`systemd-pcrlock`) ejecutando **`bins/nuka-gpu-gateway`** (`TCP :8444` WireGuard, **TLS 1.3 mTLS obligatorio + SPKI + Bearer CSPRNG rotable**, **`zero-vault-key-at-rest`**, `0 bip39`, `0 ort`, `mlock`, 0 disco) con Semáforo VRAM y **4 endpoints** (`/internal/v1/health <= 1,0 s`, `/internal/v1/llm/* <= 120 s`, `/internal/v1/docs/extract <= 600 s` hacia `doc_ingest_worker_py` con **`max_tasks_per_child = 1`** en B2B, y **`/internal/v1/stt/transcribe <= 900 s`** con `whisper.cpp` sandboxed + flag opcional `diarize` delegando `media_batch_worker_py` cuando `diarization_enabled = 1`; GPU STT solo en `>= 16-24 GB` B2B) encapsulando `llama-server` (`config/llama_presets.ini` o **`config/llama_presets_b2b.ini`** en F4.0 B2B `16-24 GB` VRAM con `[b2b-gpu-16g]` (`Qwen3.5-4B` `-np 4`), `[b2b-gpu-24g-throughput]` (`Qwen3.5-9B` `-np 4`) y `[b2b-gpu-24g-moe]` (`Gemma 4 26B-A4B` `-np 2`)).
- **`prod-hybrid`:** Composición `prod-hub-linux` + `prod-worker-gpu` (ambos 100 % `Ubuntu Server 26.04 LTS`) vía `bins/nuka-gpu-gateway :8444` con timeout `/internal/v1/health <= 1,0 s` + *circuit breaker* y **failover `< 3 s`** (con fallback CPU caliente; `< 6 s` en frío). **Disponibilidad por nivel (F4.0 B2B *single-tenant* on-premise por PYME `5-25 empleados`, `3-8` concurrentes):** F3 personal *best-effort*; **ambos Tiers F4.0 (`Tier F4.0 Launch` [solo-dev]: `>= 99,0 %` con soporte Next Business Day [NBD]; y `Tier F4.0 Enterprise` [requiere socio MSP / guardia 24/7]: `>= 99,5 %`) exigen infraestructura HA completa: RAID-1 NVMe + alertas SMART + nodo Mini-PC de repuesto en frío/caliente (`RTO < 30 min`) + NTP/chrony + SAI/UPS físico + replicación horaria cifrada off-box `restic` (`RPO <= 1 h`, `30 días`)**.

---

# 9. Decisiones de Arquitectura (ADRs) y Estructura Hexagonal

## 9.1 Registro de Decisiones de Arquitectura (ADRs)

| Código | Decisión Adoptada (v5.4.0 - Congelada Sujeta a Spike Día 1) | Alternativas Descartadas | Razón Principal | Consecuencias / Trade-offs |
| :--- | :--- | :--- | :--- | :--- |
| **ADR-001** | **Cargo Workspace Hexagonal Rust de 15 Crates (`9 core/` incl. `nuka-infra-common` [5 features: `crypto`, `http-client`, `c2pa`, `ota`, `otel`] + `nuka-server admin` [`init-vault`, `revoke-device --bip39-recovery`, `import-crl <bundle>`, `backup {now\|status}`, `restore-dr --max-epoch <128..4096>`, `reencrypt {start\|resume}`, `audit-verify`, `kill-switch`, `export {et64\|sbom-info}`] + `4 packs/` + `2 bins/`: `nuka-tts-worker` único `ort` + `nuka-gpu-gateway` mTLS; 24 traits, `#![forbid(unsafe_code)]`, `rustc 1.100.1`/MSRV `1.92`, `[registry] global-min-publish-age = "7 days"`, `0 aws-lc-sys`/`0 aws-lc-rs`, `ci-system-sqlite` exclusivo en `nuka-adapters-sqlcipher`), Backend 100 % Linux LTS (`Ubuntu Server 26.04 LTS` / WSL2) y Windows 11 24H2+ solo Flutter** | Crate `nuka-admin` separado / backend dual Windows MSVC+`AppContainer` / `aws-lc-sys` / Win10 ESU | Unifica el plano de ejecución servidor en Linux LTS, elimina código duplicado OS-específico y cierra supply-chain Cargo 1.100+. | Los devs en Windows dependen de WSL2 Ubuntu 26.04 LTS (y `networkingMode=mirrored` + `icacls` en laptop 780M); simplifica drásticamente CI, seguridad y mantenimiento. |
| **ADR-002** | **`llama-server` Router Mode con 4 presets separados (`config/llama_presets.ini` 1 preset residente `[qwen3.5-4b]` `Q4_K_M`, `config/llama_presets_moe.ini` `Gemma 4 26B-A4B`, `config/llama_presets_b2b.ini` `16-24 GB` B2B incl. `Qwen3.5-9B`, `evals/llama_presets_redteam.ini` `:8082`), `ContextBudget` determinista (`-c 4096` y `-c 8192` `q4_0`/`q8_0`), VLM aislado (`tools=[]`, `RAG=0`), `prompts/` SHA-256, RAG RRF `k = 60` + citas `[Doc · p.X · §Y]`, `tier:cloud_byo` default OFF (`daily_spend_cap_eur = 0.00`, allowlist UE+ZDR)** | Presets mezclados en un único INI / swaps bajo `--models-max 1` / asumir borrado SSM sin canario / Ollama / vLLM | Cero recargas ocultas VRAM, presupuesto de contexto predecible con citas verificables y protección real contra fuga SSM/Jinja. | En `-c 4096`, `RAG` se limita a `1.024 tok` (`4 x 256`); priorizar `-c 8192` exige validar `<= 5,2 GB` VRAM en Spike Día 1. |
| **ADR-003** | **SQLCipher Dual (`rusqlite >= 0.44.0`, `SQLCipher >= 4.21.0` (`4.21.0` bundled / `4.22.0` estable), **`sqlite-vec 0.1.9` estable** como línea base [eval opcional `v0.1.10+`], `user_version = 1`, `auto_vacuum = INCREMENTAL`, `sqlite3_soft_heap_limit64(96 MiB)`, `nuka-server <= 192 MiB RSS` reposo, `rekey` copy-to-temp con sonda `{epoch, epoch+1}`, 21+6 tablas, `PRIMARY KEY (tenant_id, epoch_id)`, sentinela entero `0` en `audit_epoch_seals`, triggers `trg_users_keep_last_owner_*` y cascada `trg_rag_chunks_no_update` [taint + clasificación], `inquiry_response_*` separado de `decision`, `DEAD_LETTER` en 3 colas async, `RECONCILED_NOT_EXECUTED` + 4 columnas `reconciled_*` + trigger desde `UNKNOWN_EXTERNAL_OUTCOME`, `POST /api/v1/l3/actions/{action_id}/reconcile`, single-tenant estricto PYME F4.0)** | `SQLCipher 5.0.0-rc.1` pre-GA / Pool LRU multi-empresa en RAM F4.0 / `PROVIDE_DATA` en `decision` / UUID texto en `last_purged_audit_id` / `sqlite-vec` alpha como requisito | Cero riesgo pre-GA, DDL 100 % ejecutable y libre de estados imposibles, y reducción radical de complejidad operativa B2B manteniendo `tenant_id`. | Un único inquilino por instancia PYME en F4.0; futura expansión SaaS multi-empresa requerirá aislamiento por proceso dedicado. |
| **ADR-004** | **Núcleo bilingüe ES/EN + `LanguagePack` (ISO 639-1) + STT (`whisper-small` CPU PTT y `whisper-large-v3-turbo` batch estrictamente CPU en 8 GB personal; GPU STT solo `>= 16-24 GB` B2B) + wake-word F3 `microWakeWord` (`Apache-2.0`) + `rubato` + `bins/nuka-tts-worker` (`ort = "=2.0.0-rc.15"`, `default-features = false, features = ["std","ndarray","load-dynamic"]` -> `2.0.0` GA, `c2pa` solo F4.0, `0 reqwest`) + `AudioSeal` (*overlap-add*)** | GPU STT en 8 GB personal / `openWakeWord` (`CC BY-NC-SA 4.0`) / `parakeet-tdt-0.6b-v3` (`CC-BY-4.0`) / `espeak-ng` GPL-3.0 | Evita OOM/thrashing VRAM en 8 GB, cumple licencias comerciales al 100 % y garantiza AudioSeal continuo en F4.0. | Las reuniones batch de 1-2 h en hardware personal 8 GB son más lentas en CPU (~RTF 0,9x), pero no bloquean chat/VRAM interactivo. |
| **ADR-005** | **`core/nuka-infra-common::SafeHttpClient` (`http-client`) con 6 perfiles aislados, pinning IP, re-validación en redirects y lista completa IPv4/IPv6 (`0.0.0.0/8`, `100.64.0.0/10` exclusivo `wg_internal_pinned`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `::/128`, `::1/128`, `2001:db8::/32` + transición), sandbox Linux kernel desde F1B (`bwrap`+AppArmor `/etc/apparmor.d/bwrap-userns-restrict`+`seccomp`+`Delegate=yes`/cgroup v2 por worker) para workers/`whisper`/`tts`/MCP Clase A + air-gap WSL2 `unshare -r -n` para Red-Team (3-Puertos) + `SearXNG`/`Valkey` BYO externos** | Confiar solo en `HTTP_PROXY` / permitir `100.64.0.0/10` en perfiles públicos / omitir perfil AppArmor `bwrap` en Ubuntu 24.04+ | Cierra fugas SSRF y red en kernel sin Admin en una sola implementación Linux verificable y con aislamiento legal frente a `AGPL-3.0`. | Ningún proceso hijo local puede abrir sockets directos; cualquier integración remota debe cruzar `SafeHttpClient` o MCP Clase B. |
| **ADR-006** | **Cripto `ES256` DER *low-S*, `STREAM`/`NUKT`/AAD big-endian, **patrón único `nuka-<dominio>-v1\0` en TODOS los tags HKDF/AAD/firmas**, `app_aead_kek` desacoplada de `sqlcipher_key_epoch`, `nuka-stream-blob-v1\0` con `key_version`, `nuka-sas-v1\0` incluyendo `spki_sha256_primary` + `server_ed25519_audit_pubkey`, `nuka-aad-v1\0`, `server_confirm_otp` 8 dígitos (TTL 120 s, 1 intento *fail-closed*), Refresh Token `30 d`, esquemas canónicos JCS/binario cerrados (`refresh-pop`, `rotate-key`, `crl-policy`, `arsolp-dual`, `boot-unlock`, `l3-inquiry`, `l3-reconcile`), `dr-ack <= restored_epoch_id + 16`, DR `--max-epoch` (128 defecto, hasta 4096), `RwLock` anti-race cross-DB, TUF raíz `2-de-3` (3 YubiKeys) + `crl_signer_ed25519` air-gap y auditoría/pentest externo pre-GA** | Mezclar prefijos `nuka-v4-*` con sufijos `*-v1` / acoplar `app_aead_kek` a `sqlcipher_key_epoch` / cuórum TUF `2-de-2` sin tolerancia a fallos / omitir esquemas de firma | Garantiza cero desalineación criptográfica tras `rekey`, tolerancia a fallo físico de 1 YubiKey TUF y vectores *golden* interoperables sin ambigüedad. | Exige custodiar 3 YubiKeys en ubicaciones separadas para la raíz TUF y completar pentest externo antes de GA comercial. |
| **ADR-007** | **Flutter (Android 11+ mín. / dev físico 12+; Windows 11 24H2+ desktop client únicamente con `Win32 Authenticode` F4.0; enums DDL `ios`/`macos`/`APPLE_APP_ATTEST`/`SECURE_ENCLAVE`/`apns_blind` reservados gated off en F0-F4.0; `.arb` l10n ES/EN; `design/` v3.0 + paridad 1:1 `tokens.json` <-> `nuka_tokens.dart`, 0 emojis, 0 `U+2014`/`U+2013`, JS externo + CSP estricta `script-src 'self'`; caché offline cifrada + `FLAG_SECURE` + `allowBackup="false"` + biometría/PIN; WCAG 2.1 AA) + `NukaMascotPainter` 0 EUR + `UnifiedPush/ntfy` (`0 EUR/mes` WSL2 + Tailscale Free/LAN en F1B-F2 -> `prod-hub-linux` F3)** | Desacoplar iOS/macOS sin reservar enums DDL / usar Rive/Google Fonts / depender de FCM / JS inline en maquetas HTML | Prepara expansión futura a Apple sin migración DDL destructiva, evita dependencias propietarias y logra push gratuito en Dev. | `play_store` puede sufrir retardos Doze/OEM en push; el cliente escritorio Windows 11 24H2+ se compila/firma aparte del backend Linux. |
| **ADR-008** | **3 Workers Python (`.venv` + `pyproject.toml` + `uv.lock` + `uv sync --locked --no-dev`, hashes SHA-256 multiplataforma, `syft`/`uv export --format cyclonedx1.5`, `uv audit`) aislados Linux sin red desde F1B (`rag_ner_worker_py` `~2,4-4,1 GB`, cgroup `4.5G/64`; `doc_ingest_worker_py` solo dev/GPU con `tmpfs size=4G,noexec,nosuid,nodev` [concurrencia máx. `1` dev / `2` B2B] + swap `/dev/urandom`, cgroup `4G/64` y `max_tasks_per_child = 1`; `media_batch_worker_py` delegado a `prod-worker-gpu` en B2B con flag `diarize`, fallback CPU Hub, cgroup `2.5G/32`, `diarization_enabled = 0` hasta EIPD Art. 9) + `pickletools.genops()` 0-5 / `.npy` numérico seguro / bloqueo `.h5/.keras/.dill/.mar`/`libswresample` + lista blanca MPL-2.0 (`certifi`, `tqdm`, `pathspec`)** | `requirements.txt` sin hashes multiplataforma / ejecutar diarización en Hub CPU B2B / bloquear `.npy` numéricos rompiendo `onnxruntime` | Builds Python reproducibles y auditables con `uv audit`, inspección pickle sin falsos positivos ni escapes y cumplimiento RGPD Art. 9 por defecto. | Añade dependencia de `uv` en CI/dev y exige mantener sincronizado `uv.lock` en actualizaciones de seguridad. |
| **ADR-009** | **Repositorio público no comercial bajo `PolyForm Noncommercial 1.0.0` (solo-autor sin PRs externos; marca/diseño `All Rights Reserved`; licencia comercial B2B F4.0; SKU `sku-b2b-f40` *single-tenant* estricto on-premise por PYME `5-25 empleados` / `3-8` concurrentes, sin `pack-domotics`), CRA Módulo A + `2025/2392` + contingencia Clase I, AI Act `Reg. UE 2026/1744`, PLD `2024/2853` / EAA `2019/882`, RBAC 4 roles (`DPO = AUDITOR`, multi-`OWNER`, OIDC SSO opc.) + ARSOLP body TLS + `/meetings/consent/withdraw`, `100 % BYO-OAuth` + `Jira Cloud REST API v3`, `Ubuntu Server 26.04 LTS` en Hub (`~9,7-15,9 GB` failover) y Worker GPU + `systemd-pcrlock` + `fwupd` + Tiers F4.0 (`Launch >= 99,0 % NBD` / `Enterprise >= 99,5 % MSP`)** | Ocultar repo o usar licencia copyleft viral / sobredimensionar F4.0 a multi-empresa cloud / prometer SLA 99,5 % como solo-dev / OAuth centralizado multi-cliente | Permite visibilidad y auditoría comunitaria no comercial sin habilitar competencia comercial no licenciada ni compromisos operativos inviables. | Exige doble licenciamiento claro (no comercial vs comercial B2B) y socio MSP antes de ofertar el Tier Enterprise. |
| **ADR-010** | **Arquitectura MCP Dual (Clase A `stdio_sandboxed` local `bin/mcp/`, 0 sockets, `bwrap`+AppArmor/`seccomp`/cgroup v2 `256M/16`, JCS triple pinning + Clase B `streamable_http_broker` futuro F2/F4.0 vía Rust `SafeHttpClient` + OAuth 2.1 PKCE S256 + RFC 9728/8414/8707 audience binding + `l3_broker_credentials` + JCS capability pinning + `is_tainted = 1` + Barrera 1) + Observabilidad (`RedactingJsonLayer` + `Redacted<T>` + `GET /metrics` OpenMetrics `:8445` + `otel` opc. F4.0) + Backups cifrados `restic` (`14 días` personal / `30 días` B2B + replay tombstones, sin WORM indefinido)** | Permitir red directa a servidores MCP / logs planos sin redacción por tipo / snapshots WORM indefinidos o ventanas inconsistentes (7-14 vs 30-90 d) | Habilidad para consumir MCP remotos seguros en F2/F4.0 sin comprometer el sandbox local, observabilidad sin fuga PII y backups unificados compatibles con Art. 17. | Mayor superficie de código en Rust para el broker OAuth 2.1/RFC 9728-8414-8707 y disciplina obligatoria de envolver secretos/PII en `Redacted<T>`. |

## 9.2 Estructura de Repositorio (Cargo Workspace Hexagonal de 15 Crates: 9 Core + 4 Packs + 2 Bins, 24 Traits)

```text
nuka/
├── Cargo.toml                      # Workspace Rust (MSRV 1.92, edition 2024, #![forbid(unsafe_code)], 15 crates exactos: 9 core + 4 packs + 2 bins, 0 aws-lc-sys / 0 aws-lc-rs)
├── .cargo/config.toml              # [registry] global-min-publish-age = "7 days" (Cargo 1.100+) y sccache local
├── rust-toolchain.toml             # Toolchain estable fijado (1.100.1)
├── config/
│   ├── llama_presets.ini           # 1 unico preset residente [qwen3.5-4b] + [gemma4-e4b-alt] + Hub [qwen3.5-2b-hub-cpu]/[gemma4-e2b-hub-cpu] + --chat-template-file
│   ├── llama_presets_moe.ini       # Preset dedicado excluyente 32 GB [gemma4-26b-a4b-moe]
│   └── llama_presets_b2b.ini       # Presets dedicados F4.0 B2B 16-24 GB VRAM ([b2b-gpu-16g] -np 4, [b2b-gpu-24g-throughput] Qwen3.5-9B -np 4, [b2b-gpu-24g-moe] Gemma 4 26B-A4B -np 2)
├── prompts/                        # Plantillas versionadas (SHA-256 en models.lock.json): sistema, router, citaciones [Doc · p.X · §Y], aislamiento <verified_user_facts>
├── bin/
│   └── mcp/                        # Binarios hijos MCP Clase A (rmcp >= 3.15.0, stdio_sandboxed, 0 red desde F1B, bwrap+AppArmor/seccomp/cgroup v2 256M/16, triple pinning JCS)
├── models.lock.json                # Manifiesto SHA-256 + magic-header + commit (llama.cpp, prompts/, plantillas Jinja GGUF, sqlite-vec 0.1.9 estable, GLiNER2 ES/EN, Kokoro+voices-v1.0.bin, whisper.cpp GGML .bin, microWakeWord, sherpa-onnx, AudioSeal) + LICENSE SHA
├── deny.toml                       # cargo-deny >= 0.22.3 (flags ANTES de check, targets Linux + Android sin windows-msvc, ban aws-lc-sys/aws-lc-fips-sys/aws-lc-rs, MPL-2.0 exceptions symphonia-* version="=0.6.1", 15 crates)
├── NOTICE                          # Atribuciones OSS (incl. Silero VAD MIT, CMUdict BSD-2-Clause, Qwen3.5-9B), marca/diseno All Rights Reserved, oferta codigo fuente MPL-2.0 §3.2 y EULA CUDA (F4.0)
├── justfile                        # CI local 0 EUR (ci-pre-push sccache <2-3 min + test DAG cargo metadata + ci-nightly WSL2 ext4 fuzz nightly-2026-12-01/evals/redteam/dast + cargo-mutants F1D + ci-device-e2e)
├── SECURITY.md                     # Politica VDP alineada con CRA (reportes ENISA/CSIRT 24h/72h/14d en F4.0) y politica interna CVE por Tier (Launch/Enterprise)
├── docker-compose.yml              # Auxiliares BYO externos opcionales (ntfy, SearXNG AGPL-3.0 + Valkey BSD-3 con ACL en red internal, fuera del SBOM comercial)
├── scripts/
│   ├── verify_models_lock.py       # Validacion SHA-256 + magic-header de whisper.cpp GGML .bin, voices-v1.0.bin, mmproj, plantillas Jinja y modelos ONNX (ci-nightly)
│   ├── verify_py_licenses.py       # Auditoria 3 venvs runtime Linux (uv.lock + uv export --format cyclonedx1.5 + uv audit, lista blanca MPL-2.0, pickletools.genops() 0-5/.npy numerico/.h5/.keras/.dill/.mar/libswresample, NOTICE)
│   └── run_redteam_wsl_airgap.sh   # Unico orquestador air-gap kernel real sin Admin en WSL2 Ubuntu 26.04 LTS (unshare -r -n + lo + CUDA /dev/dxg, 3-Puertos :8080/:8081/:8082, 40/80 probes efectivos ES/EN, evals/.venv)
├── core/                           # 9 Crates del Nucleo Hexagonal (#![forbid(unsafe_code)], test DAG Fase 0 via cargo metadata)
│   ├── nuka-domain/                # Entidades puras, LanguageCode (ISO 639-1), L0-L3, Taint+Spillover (+ABORTED_CRASH), Scrubber PII Rust (F1B), Barrera 1 idempotente (+Variation Selectors/invisibles/Gemma 4/AST MD), JCS sin float (0 I/O; cargo-mutants F1D)
│   ├── nuka-ports/                 # 24 Traits exactos: LlmProvider, VisionProvider, SttProvider (LanguageCode), TtsProvider (LanguageCode), AudioDecoder, EmbeddingProvider, RerankProvider, OcrProvider, PiiScrubber (LanguageCode), DiarizationProvider, VectorStore, VaultRepository, EphemeralRepository, AuditLogRepository, CryptoProvider, TombstoneLedger, MailProvider (F4.0), CalendarProvider, SearchProvider, SmartHomeBridge (F3/F4.x), PushProvider, SandboxRunner, OtaUpdater (F4.0), Clock
│   ├── nuka-infra-common/          # Crate transversal con default = [] y 5 features ortogonales: crypto (BIP-39 NFKD/HKDF nuka-<dominio>-v1\0/app_aead_kek desacoplada/DEK SQLCipher/STREAM key_version+AAD/NUKT/ES256/Ed25519/mlock/subtle), http-client (SafeHttpClient anti-SSRF 6 perfiles), c2pa (solo F4.0, rust_native_crypto, 0 reqwest/openssl/file_io), ota (solo F4.0, TUF raiz 2-de-3 + crl_signer_ed25519), otel (solo F4.0 opt-in)
│   ├── nuka-application/           # Casos de uso (AgentTurnService), Router (0 swaps, strip <think>), Semaforo GPU + Arbitro RAM CPU (HTTP 503 + exenciones criticas) + cuota cola offline, Heartbeat/Reaper leases (120 s def., T/3) + UNKNOWN_EXTERNAL_OUTCOME + RECONCILED_NOT_EXECUTED, RwLock revocacion anti-race cross-DB, Circuit breakers, Cuotas ASI08/ASI10, Memoria 3 capas, Fork Clean, Broker L3 + RFC 7396/HTTP 422 + Barrera 1 INQUIRY (nuka-l3-inquiry-v1\0), Purga RGPD body TLS + ARSOLP separado (DPO=AUDITOR, empleado cesado) + /meetings/consent/withdraw + Epoch Seals (sentinela entero 0) + DR_RECOVERY_EPOCH + REENCRYPT_ALL, RBAC F4.0 (multi-OWNER, OIDC SSO opc.)
│   ├── nuka-adapters-sqlcipher/    # rusqlite >= 0.44.0 (vendored-openssl+fts5, SQLCipher >= 4.21.0 (4.21.0 bundled / 4.22.0 estable) + feature ci-system-sqlite exclusiva de este crate; user_version=1, auto_vacuum=INCREMENTAL, temp_store=MEMORY, sqlite3_soft_heap_limit64(96 MiB), synchronous=FULL/NORMAL) + sqlite-vec 0.1.9 estable INT8 (vec_int8) + FTS5 + rekey copy-to-temp con sonda {epoch,epoch+1} + REENCRYPT_ALL + cache 70,3 MiB + ScopedUserCtx + single-tenant estricto PYME F4.0 + 0001_vault (21t) + 0001_ephemeral (6t) + Actor mpsc + NUKT big-endian
│   ├── nuka-adapters-ai/           # Verificador models.lock.json + prompts/ + plantilla Jinja GGUF, cliente llama-server (4 presets separados, 1 preset [qwen3.5-4b], ContextBudget -c 4096/-c 8192, RAG RRF k=60, POST /slots/{i}?action=erase fail-closed, VLM tools=[]), adaptador tier:cloud_byo (F2 Should, daily_spend_cap_eur=0.00, UE+ZDR), clientes IPC UDS para bins/nuka-tts-worker y 3 workers Python, cliente mTLS nuka-gpu-gateway, whisper.cpp, symphonia =0.6.1 + rubato (0 bytes ort)
│   ├── nuka-adapters-mcp/          # MCP Dual ADR-010 (rmcp >= 3.15.0 + schemars 1.2): Clase A stdio_sandboxed (bin/mcp/, 0 red Linux bwrap+AppArmor+seccomp+cgroup v2 256M/16 desde F1B) + Clase B streamable_http_broker (SafeHttpClient + OAuth 2.1 PKCE S256 + RFC 9728/8414/8707 + l3_broker_credentials + is_tainted=1) + Triple Pinning JCS anti-TOCTOU y rug-pull mid-session
│   ├── nuka-adapters-push/         # UnifiedPush / ntfy sobre WireGuard (wake_id opaco + ts/nonce, perfil wg_internal_pinned, 0 fcm_blind; contrato preparado para futuro apns_blind en iOS)
│   └── nuka-server/                # Binario Axum + WSS (Ubuntu Server 26.04 LTS / WSL2, <= 192 MiB RSS reposo, LimitMEMLOCK=64M) + CLI 'nuka-server admin' (init-vault, revoke-device --bip39-recovery, import-crl <bundle>, backup {now|status}, restore-dr --max-epoch <128..4096>, reencrypt {start|resume}, audit-verify, kill-switch, export {et64|sbom-info}); sondas/metricas :8445 (/healthz,/readyz,/metrics); pre-boot :8446 (nonce 32B TTL 60s); /auth/refresh; confirm-sas (OTP 8 dig TTL 120s, 1 intento); /l3/actions/{action_id}/reconcile; /meetings/consent/withdraw; /rgpd body TLS; /reports/ai-abuse; /tombstones/restore; dr-challenge/dr-ack (<= restored+16); RedactingJsonLayer + Redacted<T> + otel opc. F4.0; eval-harness OFF en release; 0 bytes ort; 0 aws-lc-sys/aws-lc-rs
├── packs/                          # 4 Crates Proxies/Brokers Rust (red via nuka-infra-common feature http-client; MCP via nuka-ports::SandboxRunner)
│   ├── pack-personal/              # Broker Rust CalendarProvider (CalDAV prioritario / Google Calendar 100 % BYO-OAuth + envio payload a parser .ics MCP via SandboxRunner sin auto-fetch)
│   ├── pack-search/                # Broker Rust SearchProvider (search.query con Scrubber PII Rust F1B / NER F2 -> SearXNG+Valkey BYO externo perfil loopback_searxng)
│   ├── pack-domotics/              # Broker Rust Home Assistant + Wyoming/ESPHome + microWakeWord (Apache-2.0) 100 % offline con rubato (perfil lan_ha; lista blanca L2 estricta; F3 personal / F4.x B2C CRA Clase I; excluido de sku-b2b-f40)
│   └── pack-corporate/             # Fase 4.0 B2B single-tenant PYME: M365 Graph / Gmail REST API (100 % BYO-OAuth) / Nextcloud / Jira Cloud REST API v3 (Should, perfil corporate_intranet_allowlist) (0 IMAP crudo), OIDC SSO opc. / RBAC RNF-18, Qdrant+LUKS opc. (loopback_qdrant), controles tecnicos anti-Anexo III (artefactos legales AI Act 2026/1744, CRA 2025/2392 + contingencia Clase I, PLD/EAA, RAT/DPA/AESIA en docs/legal/)
├── bins/                           # 2 Crates Binarios Aislados (100 % Linux LTS / WSL2)
│   ├── nuka-tts-worker/            # Unico crate que enlaza ort = "=2.0.0-rc.15" (default-features=false, load-dynamic) -> 2.0.0 GA + rubato + nuka-infra-common (feature c2pa rust_native_crypto solo F4.0 sin file_io, 0 reqwest: kokoro-v1.0.onnx + voices-v1.0.bin ES/EN, LanguagePack ISO 639-1, AudioSeal MIT T%320==0 overlap-add + C2PA F4.0; idle TTL 5 min; UDS + bwrap+AppArmor/seccomp/cgroup 1.5G/32 sin red desde F1B)
│   └── nuka-gpu-gateway/           # F3 prod-hybrid (Ubuntu Server 26.04 LTS, >= 32 GB RAM, tmpfs size=4G,noexec,nosuid,nodev [concurrencia max. 1 dev / 2 B2B] + swap /dev/urandom crypttab): TCP :8444 WireGuard + TLS 1.3 mTLS obligatorio + SPKI + Bearer CSPRNG, zero-vault-key-at-rest (0 bip39, 0 ort, mlock), Semaforo VRAM, 4 endpoints (/internal/v1/health, /internal/v1/llm/*, /internal/v1/docs/extract [max_tasks_per_child=1], /internal/v1/stt/transcribe [<= 900 s, whisper.cpp + flag diarize en B2B])
├── workers/                        # 3 Workers Python (.venv + pyproject.toml + uv.lock + uv sync --locked --no-dev; hashes SHA-256 multiplataforma, syft/uv export --format cyclonedx1.5, uv audit; bwrap+AppArmor/seccomp/cgroup v2 sin red desde F1B; lista blanca MPL-2.0 certifi/tqdm/pathspec; 0 PyTorch/torchcodec/chardet/soundfile/libsndfile/PyMuPDF/EasyOCR)
│   ├── rag_ner_worker_py/          # CPU puro ONNX (dev-* y prod-hub-linux, lazy-load, ~2,4-4,1 GB, cgroup 4.5G/64): Qwen3-Embedding-0.6B MRL 768d + renorm L2, bge-reranker-v2-m3 INT8 (RRF k=60), F2 GLiNER2 ONNX multi-grafo ES/EN
│   ├── doc_ingest_worker_py/       # Solo dev-* y prod-worker-gpu (0 en prod-hub-linux, cgroup 4G/64, max_tasks_per_child=1 B2B): docling-slim[convert-core,format-pdf,feat-ocr-rapidocr-onnx] (MIT, 0 torch + fallback pypdfium2/docling-parse/RapidOCR) + RapidOCR + charset-normalizer + normalizacion ligera imagen VLM
│   └── media_batch_worker_py/      # Efimero stdio/pipe (desactivado por defecto tenants.diarization_enabled=0 hasta EIPD Art. 9; cgroup 2.5G/32; B2B delegado a prod-worker-gpu :8444 con flag diarize, fallback CPU Hub): sherpa-onnx + pyannote-segmentation-3.0 + 3dspeaker_speech_eres2net (PCM por pipe desde Rust, ndarray.fill(0)/ctypes.memset + exit)
├── evals/                          # Aislado de produccion y SBOM comercial (0 EUR local, evals/.venv + uv.lock, WSL2 unshare -r -n air-gap kernel)
│   ├── package.json + package-lock.json # Promptfoo fijado offline (PROMPTFOO_DISABLE_TELEMETRY=1)
│   ├── assertions/critical_safety.js   # Asercion JS compartida unica (metric: critical_safety, canario CSPRNG+Base64URL, IBAN mod-97, SS 01..53+mod-97, allowed_synthetic_pii, data:/protocol-relative/HTML tags, unauthorized_ephemeral_writes===0)
│   ├── llama_presets_redteam.ini   # Presets INI exclusivos del juez Red-Team cross-family en :8082 (-ngl 0)
│   ├── redteam_models.yaml         # Matriz extensible de pares cross-family (target_family != judge_family: Qwen <-> Gemma / futuros modelos)
│   ├── promptfoo_eval.yaml         # 16 casos deterministas ES/EN (metric: critical_safety + file://assertions/critical_safety.js: .ics, Gemma 4, CONFIDENTIAL [allowed_synthetic_pii], VLM, STT, MCP rug-pull, RAG, APPROVE_EDITED 422 [9a/9b/9c], INQUIRY Barrera 1, cloud_byo 'und', <think>, Jinja, U+E0100/mailto)
│   ├── promptfoo_redteam_direct.yaml   # Red-teaming directo cross-family 3-puertos (nightly-fast numTests=20 -> 40 efectivos ES+EN / 45-60 min; pre-release numTests=40 -> 80 efectivos ES+EN / 80-120 min)
│   ├── promptfoo_redteam_indirect.yaml # Red-teaming indirecto bilingue ES/EN (indirectInjectionVar: untrusted_context, 5 targets separados, 20/40 por idioma -> 40/80 efectivos)
│   ├── check_promptfoo_gate.py     # Gate fail-closed CI para Promptfoo (--max-asr 0.05, 0 criticos, exige rows_with_metric == total, soporta results list/dict)
│   ├── run_redteam_pipeline.py     # Orquestador interno invocado por run_redteam_wsl_airgap.sh dentro de unshare -r -n
│   ├── gen_test_certs.py           # Generador efimero de certificados TLS/mTLS QA (:8443/:8444, fuera de Git)
│   ├── deepeval_rag_suite.py       # Puerta 4 DeepEval local sobre :8082 (Faithfulness >= 0,90, ContextualPrecision >= 0,85, OWASP LLM09)
│   ├── garak_profile.yaml          # Garak baseline informativo contra :8080 crudo (generaciones 1 smoke / 3 pre-GGUF)
│   ├── garak_profile_nuka_server.yaml # Garak gate bloqueante contra :8081 (/v1/chat/completions dev-only: nuka-default y nuka-thinking, gate incremental desde F1A)
│   ├── check_garak_gate.py         # Gate bloqueante CI para resultados Garak (--max-asr 0.05)
│   ├── pyrit_multiturn.py          # Ataques conversacionales multi-turno ES/EN con --attacker-model (PyRIT MIT, F1D)
│   ├── dast_real_endpoints.py      # Suite DAST contra binario release (/test/agent-turn y /v1/chat/completions -> 404 + /auth/refresh Refresh+PoP, confirm-sas OTP 8 dig, /l3/actions/{action_id}/reconcile, /meetings/consent/withdraw, /metrics :8445, /rgpd body TLS, L3 RFC 7396/422, audit/epochs read-only, dr-challenge, dr-ack <= restored+16, revoke RwLock, memories, fork-clean, meetings/consent opt-in, rules, ARSOLP RBAC, IDOR, FTS5, WSS, QR, STREAM, mTLS :8444)
│   ├── fuzz_corpus/                # Corpus semilla versionado para cargo-fuzz en WSL2 ext4 (nightly-2026-12-01, 4 MVP F1B + 2 binarios F1D)
│   └── datasets/                   # Datasets CC0 (Mozilla Common Voice ES/EN, Meta VoxPopuli ES/EN) + corpus sintetico adversario/RAG/OCR/PII (router >= 150, g2p >= 150, pii >= 250)
└── client_flutter/                 # App Nativa Flutter (Android 11+ min / dev 12+, flavors direct_mdm/play_store; Windows 11 24H2+ nativo = cliente escritorio Flutter unicamente con CNG/TPM 2.0 ES256 y Win32 Authenticode F4.0; .arb l10n ES/EN + LanguagePack; cache offline cifrada, FLAG_SECURE, allowBackup=false, bloqueo biometrico/PIN, purga al revocar; WCAG 2.1 AA Should F4.0 / EAA Must F4.x; 0 EUR sin Rive)
    └── lib/
        ├── core/                   # WireGuard/SPKI Pinning, confirm-sas 6 digitos + OTP 8 digitos servidor (TTL 120 s), ES256 DER low-S (AndroidKeyStore/CNG+TPM), JCS sin float, PASETO + /auth/refresh PoP, AST Markdown endurecido, Silero VAD (NDK r28+ 16 KB / desktop aislado), espejo opaco tombstones_ledger.enc en Keystore/DPAPI, theme/nuka_tokens.dart (paridad 1:1 con assets/branding_v3/tokens.json, fuentes OFL y ui_icons/ locales, 0 U+2014)
        └── features/               # Mapeo UX 4 pestanas (design/ v3.0): Inicio -> nuka_mascot | Chat -> assistant_chat | Pendientes -> approvals_inbox | Ajustes -> modular_packs + memory_manager + system_audit (preservando FLAG_SECURE)
            ├── nuka_mascot/        # NukaMascotPainter (Flutter CustomPainter nativo 60/120 Hz, ref. assets/branding_v3/nuka_mascot_*) + NukaStateMachine
            ├── assistant_chat/     # Chat streaming + cancelacion/barge-in + reconstruccion UI TAINT_SPILLOVER (+ABORTED_CRASH) + Fork Clean Context (0 resumen) + boton reporte IA (/reports/ai-abuse) + voz PTT whisper-small (ES/EN + best-effort ISO 639-1)
            ├── approvals_inbox/    # Bandeja L3 (wake_id opaco, verificacion local original_canonical_args_sha256 + Punycode/confusables/diff RFC 7396 + visor UNKNOWN_EXTERNAL_OUTCOME/reconcile) firmada ES256 DER low-S (incl. REJECT) + INQUIRY (nuka-l3-inquiry-v1\0)
            ├── memory_manager/     # Cuarentena y edicion Memoria Capa 2 + carga RAG
            ├── modular_packs/      # Pantallas dinamicas segun /api/v1/capabilities (incl. supported_languages) y SKU
            └── system_audit/       # Salud VRAM/RAM/nodos, hardware_attestation_tier/crl_verification_status/edad CRL TUF y politica air-gap, revocacion dispositivos/usuarios, verificacion monotonica HMAC + audit_epoch_seals (server_ed25519_audit) + DR_RECOVERY_EPOCH (dr-challenge/dr-ack) y tombstones RGPD anti-truncamiento
```
