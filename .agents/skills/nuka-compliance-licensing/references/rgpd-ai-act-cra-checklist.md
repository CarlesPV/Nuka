# EU/ES Regulatory Compliance Checklist: RGPD, AI Act, CRA, PLD, EAA, Stores (Nuka v5.4.0)

Source of truth: `docs/02_Documento_de_Requisitos.md` section 5 (`RLEG-01`..`RLEG-13`), `docs/04_Ingenieria_Seguridad_y_QA.md` section 5.3 item 5 and section 6.4.

## 1. RGPD & LOPDGDD (Spain / EEA)

- **Scope:** Personal-first F0-F3; F4.0 B2B targets **general unregulated SMEs** in Spain/EEA (excludes public administrations/ENS, NIS2/DORA/regulated sectors, and non-EEA transfers).
- **Data Classification & Domestic Exemption (`RLEG-01`):** Mandatory `PERSONAL` / `INTERNAL` / `CONFIDENTIAL` / `TERCEROS`. `nuka_vault.db` enforces `CHECK (data_classification != 'TERCEROS')`. Minors: age `>= 14 years` (Art. 8 RGPD / LOPDGDD Art. 7; verifiable parental consent required in B2C F4.x).
- **Meetings & Diarization (`RLEG-07`, `RLEG-08`):**
  - `tenants.diarization_enabled = 0` **by default** until a signed **Art. 9 DPIA (EIPD)** approves ephemeral CPU embeddings; permanent fallback without biometrics (manual speaker labels) remains supported.
  - Zero cross-meeting voiceprints persisted (`ndarray.fill(0)` / `ctypes.memset` + `exit()`).
  - `meeting_consent_records` has **NO `ON DELETE CASCADE`** (preserves `owner_user_id_snapshot`, pseudonymized `participant_hmacs_json` + `blind_key_version`, legal block **3 years** under Art. 17.3.e RGPD / LOPDGDD Arts. 32, 72, 78).
  - Default `consent_mode = 'EXPLICIT_OPT_IN'`; Art. 7.3 withdrawal via `POST /api/v1/meetings/consent/withdraw` (full delete `< 60 s` by default; optional B2B anonymization only with independent Art. 6.1.b/f basis).
- **ARSOLP & Art. 17 vs Backups (`RLEG-06`):**
  - Legal response SLA **`<= 1 month`** (Art. 12.3; max `+2 months` extension with notice). Art. 22 guaranteed (zero solely automated decisions with legal effect; L3 requires human `ES256`).
  - Covers **Arts. 15/16/17/18/20/21** (access, rectification, erasure, restriction, portability, objection) via `POST /api/v1/rgpd/subjects/{erase,restrict,access,rectify,export,object}` with identifiers strictly in **TLS JSON body** (zero HMAC/PII in URL or logs).
  - Plain ES/EN UX explanation of crypto-shredding/`NUKT` tombstones with zero dark patterns; Art. 20 machine-readable export.
  - Linked erasure `< 60 s` across 7 `subject_links` tables (`meeting_consent_records` legally blocked 3 y).
  - **`DPO = AUDITOR` role:** In F4.0 B2B, `ADMIN` executes blind `erase`/`restrict` only; `access`/`export`/`rectify`/`object` require data subject or dual `AUDITOR`+`OWNER` approval.
  - **No indefinite WORM backups:** `restic` rotates **`14 d` personal / `30 d` B2B**; every restore MUST replay `tombstones_ledger.enc` (`NUKT`) before opening `:8443`.
- **Pre-F2 Mandatory Gate (`RLEG-05`, `RLEG-11`):** Signed EIPD/DPIA (Art. 9 + Art. 6.1.f if used), updated RAT (Art. 30), DPO assessment (Art. 37, `AUDITOR`), ePrivacy/LSSI-CE check (zero telemetry/non-essential cookies), and **100% BYO-OAuth** (`0 USD/yr` CASA AL1).
- **Labor & B2B DPA (`RLEG-12`, F4.0):** LOPDGDD Arts. 87 (device/mail policy), 88 (digital disconnection windows), 89 (audio recording proportionality), **ET Art. 64.4.d** exportable algorithmic transparency sheet for RLT, DPA Art. 28 template + zero-access support, Arts. 33/34 breach workflow (Art. 33.5 log retained **`>= 5 years`**).

### Unified Default Retention Table

| Artifact | Default Retention | Purge / Art. 17 Mechanism |
|---|---|---|
| `nuka_vault.db` | User-controlled (personal) / `36 months` (B2B) | ARSOLP `< 60 s` (`FTS5 secure-delete=1` + `vec0` + `STREAM`) + `NUKT` |
| `nuka_ephemeral.db` | Data TTL: `72 h` chats/chunks, `48 h` resolved, `7 d` pending (CSPRNG key `rekey` every `24 h`) | Destroy & recreate when empty, on Art. 17, and on Runbook 2 |
| Operational JSON logs | `30 d / 500 MB` | Daily rotation; `RedactingJsonLayer` (0 PII) |
| `security_audit_logs` | `12 months` | `RETENTION_PURGE` seal (`OLD.retain_until <= sealed_at`) |
| `audit_epoch_seals` | Permanent (0 PII) | Hashes/seals only |
| `meeting_consent_records` / `rgpd_erasure_tombstones` | `<= 3 years` | Legal block (Art. 4.5 / 17.3.e), then purge |
| Encrypted `restic` backups (3-2-1) | `14 d` personal / `30 d` B2B | Physical purge on expiry; `NUKT` replay on restore |
| RGPD Art. 33.5 breach register | `>= 5 years` | Internal statutory proof obligation |
| CRA technical dossier | `>= 10 years` | CRA Art. 13.13 (zero PII) |

## 2. EU AI Act (`Reg. (UE) 2024/1689` + Omnibus `Reg. (UE) 2026/1744` + `AESIA v2.0`)

- **Roles & Art. 25 Alert:** Nuka is **Provider** of the base F4.0 B2B SKU; the SME is **Deployer**. Under **Art. 25**, any SME/integrator that rebrands or substantially modifies prompts/models/intended purpose assumes **Provider** duties.
- **Art. 4 (AI Literacy):** Provide corporate AI Literacy Kit (obligation of means post-`2026/1744`).
- **Art. 5(1) Prohibitions:** Zero workplace emotion inference/biometrics; **`Art. 5(1)(ba)` and `(bb)`** (NCII/CSAM, effective **2 Dec 2026**) enforced via no image generation in F0-F4.0 and blocked prompts.
- **Art. 50 Transparency:**
  - `50(1)` / `50(5)`: Clear, accessible AI interaction notice from F1C-core.
  - `50(2)` (F4.0 Day 1): Machine-readable marking on **text** (`JSON-LD`/C2PA manifest) and **audio** (`c2pa` `rust_native_crypto` with C2PA Trust List CA `~USD 289-600/yr` + TSA RFC 3161 in GA; dev self-signed PKI) + imperceptible **`Meta AudioSeal`** (`MIT`, `< 1 s`, `>= 99%`).
  - `50(4)`: Legal scope applies to published deepfakes/AI text on matters of public interest (not internal private minutes, though optional internal tag is retained).
- **Annex III `4.a` & `4.b` Exclusions:** Deferred by `2026/1744` to **2 Dec 2027** (Annex III) and **2 Aug 2028** (Annex I). Contractually and technically excluded (no CV screening, no worker scoring/monitoring, no Art. 6.3 reliance; audit logged + DPA/EULA clause).
- **Guidance & Prompt Pinning:** Align technical dossier with **AESIA v2.0** (17 Jul 2026 soft law) and ISO/IEC 27001 / 42001. Pin all production `prompts/*.txt` templates in `models.lock.json` (`5` pinned as of F1A Step 1).
- **Dev Playbook B Isolation:** Synthetic generation (`evals/generators/`, env-only `GEMINI_API_KEY`) is strictly dev-only, excluded from commercial SBOM/production/`tier:cloud_byo`, and prohibited on real PII, secrets, or `All Rights Reserved` assets.

## 3. CRA (`Reg. (UE) 2024/2847` + `Reg. Ejec. (UE) 2025/2392`)

- **F0-F3:** **Exempt** (strictly non-commercial public repo, zero monetization/commercial distribution). SBOM + `SECURITY.md` maintained proactively from F0.
- **F4.0 B2B (`sku-b2b-f40`, excludes `pack-domotics`):**
  - Legal memo under `Reg. 2025/2392` assessing Module A (vault/RBAC auxiliary) with explicit **Class I contingency** (`+3-6 months`, `~12,000-30,000 EUR`) if external counsel classifies credential broker/IAM as an important product.
  - **Technical dossier retention:** **`>= 10 years`** (Art. 13.13, or support period if longer).
  - **ENISA/CSIRT statutory reporting (since 11 Sep 2026, invariant across Tiers):** **`< 24 h`** early warning, **`< 72 h`** technical notification, **`< 14 d`** final report.
  - **OTA Security Updates:** Signed Ed25519 for **`>= 5 years`** (`nuka-infra-common` feature `ota`), TUF root quorum **`2-of-3` YubiKeys** offline, `crl_signer_ed25519` subkey (air-gap policy `<= 180 d` signed by `OWNER`).
  - **Pre-GA Gate:** Independent external crypto audit + pentest (`~8,000-18,000 EUR`) before CE marking (**11 Dec 2027**). Close active upstream blockers **`blk-89a688`** (`SQLCipher 4.21.0/3.54.1 -> 4.22.0/3.55.0`), **`blk-780323`** (`ort =2.0.0-rc.15 -> 2.0.0 GA`), and F2 **`sherpa-onnx` `'espeak'` symbol audit** before commercial release.
  - **Repository & Release Hygiene:** Commits use GitHub `noreply` email; generated `.docx` deliverables in `docs_oficiales/` are never committed to Git (GitHub Release assets only).
- **F4.x B2C (`pack-domotics`):** Separate SKU under **CRA Class I**.

## 4. PLD (`Dir. (UE) 2024/2853`), EAA, and Store Rules

- **PLD (`2024/2853`):** Spain BOE transposition pending as of 21 Dec 2026 (interim regime `RDL 1/2007`). F4.0 requires professional indemnity + cyber insurance (`~800-2,500 EUR/yr`), 10 y version/QA/pentest evidence, and security updates. Non-professional data corruption liability is primarily critical for F4.x B2C.
- **EAA (`Dir. 2019/882` / `EN 301 549` / `WCAG 2.2 AA/AAA`):** Commercial `Should` in F4.0 B2B; legal `Must` in F4.x B2C (document **Art. 4.5 microenterprise exemption** analysis where applicable). See `nuka-flutter-client/references/accessibility-eaa-wcag22.md` and `nuka-ux-design-system/references/wcag22-aaa-and-eu-legal-ux.md`.
- **Google Play (`play_store` flavor, `RLEG-13`):** NO `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` (reserved for `direct_mdm`; disclose Doze push delays), in-app AI abuse report (`POST /api/v1/reports/ai-abuse`), honest *Data Safety*, no public `ntfy.sh`, **Android NDK r28+ 16 KB ELF** (`readelf -l`, `Align = 0x4000`) on all `.so` libs.
- **Windows 11 `24H2+` / Microsoft Store:** `Win32 Authenticode` (and optional MSIX) applies **strictly to the Flutter desktop client**; `nuka-server` and `prod-worker-gpu` are 100% `Ubuntu Server 26.04 LTS`.
