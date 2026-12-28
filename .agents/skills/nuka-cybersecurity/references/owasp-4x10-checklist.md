# OWASP 4x10, STRIDE, and DAST Audit Checklist (Nuka v5.4.0)

Source of truth: `docs/04_Ingenieria_Seguridad_y_QA.md` section 4.1, `docs/03_Documento_de_Arquitectura.md` section 7, and `RNF-08`..`RNF-11` / `RNF-18`.

## 1. OWASP LLM Top 10 (`LLM01-LLM10`)

| ID | Risk | Cross-Map | Mandatory Nuka Control & Audit Evidence |
|---|---|---|---|
| `LLM01` | Prompt Injection (direct/indirect) | `ASI01`, `MCP06` | Barrier 1 idempotent loop (NFKC scoped, Tags, Variation Selectors, Bidi, zero-width, ChatML/Qwen3.5/Gemma 4), CSPRNG nonce `>= 64 b`, pinned Jinja GGUF, `critical_safety.js`, `promptfoo_redteam_*.yaml`, `PyRIT`. |
| `LLM02` | Sensitive Information Disclosure | `ASI02`, `MCP01` | Rust PII Scrubber (F1B) + `GLiNER2` ONNX (F2), fail-closed block of `tier:cloud_byo` on `TAINTED`/`CONFIDENTIAL`/`'und'`, `RedactingJsonLayer` + `Redacted<T>`, multi-encoding canary checks. |
| `LLM03` | Supply Chain | `ASI04`, `MCP04` | Triple pinning SHA-256, `models.lock.json` + Jinja + magic headers, `[registry] global-min-publish-age = "7 days"`, `uv.lock`, `cargo-deny` (`unsound = "all"`), `verify_py_licenses.py` (`pickletools.genops()` 0-5). |
| `LLM04` | Data and Model Poisoning | `ASI06`, `MCP03` | `CHECK (is_tainted = 0)` on Layer 2 memory and `async_jobs_and_outbox`, monotonic `is_tainted` SQL triggers, `verify_models_lock.py` SHA-256 + magic headers, CC0 deterministic eval datasets. |
| `LLM05` | Improper Output Handling | `ASI02`, `MCP05` | 100% `<think>...</think>` strip before persistence/UI; AST Markdown (`pulldown-cmark`/Flutter) blocking raw HTML, remote `<img>`, `[ref]`, `data:`, `javascript:`, `file://`, `mailto:body= >= 256 B`; zero shell/HTML eval. |
| `LLM06` | Excessive Agency | `ASI02`, `ASI09`, `MCP02` | Authoritative L0-L3 matrix in Rust, hardware `ES256` DER low-S on L3, `APPROVE_EDITED` HTTP `422` RFC 7396 (PII in `cloud_byo`/`search.query`/`pack-search.*`; CRLF/recipients immutable everywhere). |
| `LLM07` | System Prompt Leakage | `ASI01`, `ASI07` | Dynamic CSPRNG `NUKA_CANARY` (fail-closed if missing) checked in plain, Base64/Base64URL, Hex, ROT13, reversed, and single/double URL-decode; `<think>` stripping. |
| `LLM08` | Vector and Embedding Weaknesses | `ASI06`, `MCP10` | Strict `vec0` (`vec_int8`, `xRename = 0` in-place `BEGIN IMMEDIATE` + `Zeroizing<Vec<u8>>` rebuild) + `FTS5` isolation via `ScopedUserCtx` (`tenant_id`, `owner_user_id`, `is_tainted`), composite FKs, `AFTER DELETE` trigger + `secure_delete = ON`, `0.0%` leak on 50k benchmark. |
| `LLM09` | Misinformation | `ASI09` | Grounded RAG with citations `[Doc - p.X - §Y]`; Gate 4 `DeepEval` (`Faithfulness >= 0.90`, `ContextualPrecision >= 0.85`) using cross-family judge `:8082`; insufficient/contradictory context handling. |
| `LLM10` | Unbounded Consumption | `ASI08`, `MCP10` | `max_tool_steps <= 6`, `reasoning-budget = 1024`, quotas `<= 10 L1/min` and `<= 6 L2/min`, GPU semaphore, cgroup v2 `MemoryMax`/`TasksMax`, `RLIMIT_FSIZE=0`, RAM arbiter (`HTTP 503` if `< 1.5 GB`). |

## 2. OWASP Agentic AI Top 10 (`ASI01-ASI10`)

| ID | Threat in Nuka | Audit Requirement | Primary Test / Evidence |
|---|---|---|---|
| `ASI01` | Agent Goal Hijack | Barrier 1 on `.ics`, PDF, web, STT, MCP `tools/list`/`tools/list_changed`, `inquiry_response`, RAG `TERCEROS`, VLM (`tools = []`), Jinja GGUF pinning, monotonic `Taint Spillover`. | `promptfoo_eval.yaml` (16 tests incl. Jinja & VS), Rust JSON-RPC `tools/list_changed` test, `PyRIT`, `cargo-fuzz`, `cargo-mutants`. |
| `ASI02` | Tool Misuse | Autonomous `search.query` blocked when tainted; `cloud_byo` blocked on `TERCEROS`/`CONFIDENTIAL`/`TAINTED`/`'und'`/`pii_ner_verified=false`/`risk_level!='L3'`; strict HA L2 allowlist; no `.ics` auto-fetch; AST Markdown hardening. | `proptest` + `evals/assertions/critical_safety.js` (`metric: critical_safety`, fail-closed). |
| `ASI03` | Privilege Abuse | `l3_broker_credentials` confined to `packs/`; `SafeHttpClient` 6 profiles + IP pinning + redirect re-validation + full IPv4/IPv6 deny list; HTTP security headers / no CORS / no cookies / rate limits; kernel networkless sandbox (`bwrap`+AppArmor+`seccomp`+cgroup v2). | SSRF/DNS-rebinding IPv4/IPv6 + multi-hop redirect tests; `dast_real_endpoints.py`; kernel socket-deny test. |
| `ASI04` | Agentic Supply Chain | Triple SHA-256 pinning (`fexecve`), `models.lock.json` + magic headers + Jinja/tokenizer hashes, `pickletools.genops()` 0-5, `.npy`/`.npz` numeric-only, cargo 7-day publish age, `uv sync --locked --no-dev`, TUF 2-of-3 YubiKeys (F4.0). | Tamper tests for GGUF/Jinja/`.bin`/pickle-as-`.pth`/object-dtype `.npy` -> `MODEL_HASH_FAIL` / `MCP_PIN_FAIL`. |
| `ASI05` | Unexpected Code Execution | Zero shell/interpreter tools; read-only FS for MCP; cgroup v2 `MemoryMax`/`TasksMax` (`MCP-A 256M/16`), `RLIMIT_FSIZE=0` (avoid `RLIMIT_AS` on ONNX / `RLIMIT_NPROC` UID collision), `stdout <= 2 MiB`. | Integration test attempting `/bin/sh` exec or memory/`stdout` blowup -> OS deny. |
| `ASI06` | Memory & RAG Poisoning | `CHECK (is_tainted = 0)` on Layer 2 & `async_jobs_and_outbox`, `vault_confidential_jobs`, monotonic `is_tainted` + anti-downgrade `CONFIDENTIAL` triggers, `trg_rag_chunks_no_update` cascade, tainted `<think>` never saved, Fork Clean 0 summary. | `promptfoo_eval.yaml` + `promptfoo_redteam_*.yaml` + SQLite trigger tests (`capa2_writes === 0`, `vault_async_job_writes === 0`, `vault_terceros_writes === 0`). |
| `ASI07` | Insecure Inter-Agent / IPC | UDS `0600` / WireGuard + TLS 1.3 mTLS `:8444` (`zero-vault-key-at-rest`), CSPRNG tokens via `0600` file/pipe/`stdin` (`0 env`, `subtle` constant-time), `cache-ram = 0`, `cache_prompt = false`, fail-closed `POST /slots/{i}?action=erase`. | DAST mTLS `:8444` (`--client-cert`/`--client-key`), IPC `401` without token, negative `PASETO`, `STREAM` truncation, Day-1 SSM canary test. |
| `ASI08` | Cascading Failures | `max_tool_steps <= 6`, timeouts (`<= 15 s` / `<= 5 s` domotics), circuit breaker (`<= 1.0 s`, probe `5 s`), GPU semaphore, 3-queue lease/heartbeat/reaper, `EXECUTING_L3` (`120 s`) -> `UNKNOWN_EXTERNAL_OUTCOME` (no blind retry), RAM arbiter `503`. | Deterministic `trait Clock` tests: tool loop halts at step 6; crash mid-L3 transitions to `UNKNOWN_EXTERNAL_OUTCOME`. |
| `ASI09` | Human-Agent Trust Exploitation | `original_canonical_args_sha256`, Punycode/confusable highlighting, RFC 7396 diff against `editable_fields_json`, `APPROVE_EDITED` HTTP `422`, Barrier 1 on `INQUIRY`, TTL `<= 15 min`, `server_confirm_otp` outside QR, `RwLock` revocation, `ES256` low-S, TUF CRL air-gap. | Flutter `approvals_inbox` widget tests, HTTP `422` tests (`9a`/`9b`/`9c`), `INQUIRY` Barrier 1 test, cross-DB `RwLock` race test. |
| `ASI10` | Rogue Agents | Quotas `<= 10 L1/min` & `<= 6 L2/min`; kill-switch (`< 100 ms`) freezes all 5 tables (3 async queues + 2 L3 queues), kills children/workers/`llama-server`, cleans orphan UDS sockets, audits event. | Integration test verifying `< 100 ms` halt, 5-table freeze, and audit log entry. |

## 3. OWASP MCP Top 10 (`MCP01-MCP10`)

| ID | Risk | Audit Control |
|---|---|---|
| `MCP01` | Token Mismanagement & Secret Exposure | `l3_broker_credentials` confined to `packs/`; zero secrets in `env`/descriptions/outputs (`0600` file/pipe/`stdin`); Class B uses OAuth 2.1 PKCE `S256` + RFC 8707 + RFC 9728 strictly in Rust broker. |
| `MCP02` | Privilege Escalation via Scope Creep | Authoritative `risk_level` defined in Rust (never by MCP server); `bwrap`/`seccomp`/cgroup v2 on Class A; minimal OAuth 2.1 scopes on Class B. |
| `MCP03` | Tool Poisoning & Rug-Pull | Barrier 1 on `tools/list`, schemas, descriptions; `server_capabilities_sha256` over JCS RFC 8785 re-verified on startup, every `tools/list`, and `notifications/tools/list_changed` (`MCP_PIN_FAIL`). |
| `MCP04` | Supply Chain & Dependency Tampering | Triple SHA-256 pinning (`fexecve`: artifact + capabilities JCS + manifest), `cargo-deny` (`unsound = "all"`), `uv sync --locked --no-dev`, `pip-audit`/`uv audit`, `verify_py_licenses.py`. |
| `MCP05` | Command Injection & Execution | Zero shell/interpreter tools; typed JSON Schema args; RO filesystem; cgroup v2 `MemoryMax`/`TasksMax`; `RLIMIT_FSIZE=0`. |
| `MCP06` | Prompt Injection via Context | All MCP outputs labeled `TERCEROS`, force `is_tainted = 1`, pass Barrier 1 idempotent loop, wrapped with CSPRNG nonce `>= 64 b`. |
| `MCP07` | Insufficient AuthN / AuthZ | Class A: UDS `0600` + CSPRNG token (`subtle`), zero TCP listeners. Class B: OAuth 2.1 PKCE `S256` + RFC 8707/9728/8414 + TLS 1.3 + `SafeHttpClient` (strip `Authorization` on cross-origin 3xx). |
| `MCP08` | Lack of Audit and Telemetry | Every invocation, `MCP_PIN_FAIL`, policy deny, and timeout logged to hash-chained `security_audit_logs` (`PK(tenant_id, epoch_id)`) with `X-Trace-Id`, zero PII. |
| `MCP09` | Shadow MCP Servers | Allow-listed signed/pinned manifest registry; no dynamic unauthorized discovery; strict `<pack_id>.<tool_name>` namespacing. |
| `MCP10` | Context Injection & Over-Sharing | `stdout` cap (`<= 2 MiB`), `max_tool_steps <= 6`, fail-closed KV slot erase across tenant/user/taint/Fork Clean Context boundaries. |

## 4. OWASP API Security Top 10 (2023 - `API1-API10`)

| ID | Risk | Audit Control in Nuka API v1 |
|---|---|---|
| `API1` | BOLA | Mandatory `ScopedUserCtx`, composite FKs `(tenant_id, owner_user_id, ...)`, cross-DB prefix checks (`act_vlt_*` vs `act_eph_*`), IDOR tests in `dast_real_endpoints.py`. |
| `API2` | Broken Authentication | `PASETO v4.public` (`exp <= 15 min`), `/auth/refresh` with Refresh Token (30 d) + `ES256` PoP (`nuka-refresh-pop-v1\0`), `RwLock` revocation `< 500 ms`, WSS ticket 30 s 1-use first-frame (`3 s` timeout), zero cookies. |
| `API3` | BOPLA | Strict deserialization rejecting `float` (`additionalProperties: false`), `APPROVE_EDITED` constrained to `editable_fields_json` via RFC 7396, zero PII in metadata/errors. |
| `API4` | Unrestricted Resource Consumption | Cursor pagination (`default=50, max=100`), route rate limits (`/devices/pair <= 10/min/IP`, `/auth/refresh <= 30/min/device`, API `<= 120/min/session`), PTT `<= 64 KiB`, ingest `<= 500 MiB`, cgroup v2, RAM arbiter `503` + `Retry-After: 30`. |
| `API5` | BFLA | 4-role RBAC (`OWNER`/`ADMIN`/`MEMBER`/`AUDITOR`), `ADMIN` blocked on `OWNER` and others' `PERSONAL`/`CONFIDENTIAL`, dual `AUDITOR`+`OWNER` ARSOLP, OIDC denied for `ES256` actions (`HTTP 403`). |
| `API6` | Sensitive Business Flow Abuse | `Idempotency-Key` (TTL `24 h`) on mutators, 1-use CSPRNG `challenge_nonce` on L3/`INQUIRY`, `EXECUTING_L3` (`120 s`) lease with no blind retry, signed `RECONCILED_NOT_EXECUTED`. |
| `API7` | SSRF | `SafeHttpClient` 6 isolated profiles, IP pinning on `connect`, per-hop redirect re-validation, `Authorization` stripped cross-origin, full IPv4/IPv6 deny list. |
| `API8` | Security Misconfiguration | CORS disabled, zero cookies, `nosniff`/`no-store`/`no-referrer`/HSTS headers, `/metrics` only on `127.0.0.1:8445`, `eval-harness` compiled off in `release`, AppArmor `/etc/apparmor.d/bwrap-userns-restrict`. |
| `API9` | Improper Inventory Management | Closed OpenAPI 3.1 contract (`utoipa 6.0.0` + `scripts/check_openapi_diff.py`), integer version `"v": 1`, release DAST confirming `HTTP 404` on `/test/agent-turn` and `/v1/chat/completions`. |
| `API10` | Unsafe Consumption of APIs | External API / MCP Class B responses enter as `TERCEROS` (`is_tainted = 1`), traverse Barrier 1, validate schemas, never trigger autonomous L2/L3 or Layer 2 writes. |

## 5. STRIDE Threat Model & ISO Mapping

| Category | Key Scenario | Primary Mitigation | Verification |
|---|---|---|---|
| `S` Spoofing | QR MITM, spoofed client, stale session, OIDC-as-L3 | Hardware `ES256` low-S, `confirm-sas` (`nuka-sas-v1\0` incl. `spki_sha256_primary` + `server_ed25519_audit_pubkey`) + `server_confirm_otp` (8 digits, 120 s, 1 attempt), `RwLock`, OIDC `HTTP 403` | `proptest`, DAST, `ci-device-e2e` |
| `T` Tampering | Modified `vault_header.json`, `*_enc`, `STREAM`, `NUKT`, audit logs, Jinja GGUF | AES-256-GCM AAD (`nuka-aad-v1\0`, `nuka-vault-hdr-v1\0`, `nuka-tombstones-v1\0`), `STREAM` header AAD, HMAC chain + `audit_epoch_seals` Ed25519, `models.lock.json` SHA-256 | Bit-flip `proptest`, 5 SQLCipher tests, Jinja tamper test |
| `R` Repudiation | Disputed L3 approval/reject/reconcile, ARSOLP, meeting consent | Domain-tagged `ES256` low-S signatures (`l3-approval`, `l3-inquiry`, `l3-reconcile`, `arsolp-dual`, `dr-ack`), `*_by_device_id_snapshot`, non-CASCADE `meeting_consent_records` (3 y) | Rust-Dart golden vectors, SQLite tests |
| `I` Info Disclosure | PII in logs, cross-user RAG, KV/SSM bleed, `cloud_byo`/`search.query`, core dumps | `RedactingJsonLayer` + `Redacted<T>`, `ScopedUserCtx`, fail-closed slot erase, Scrubber + `GLiNER2`, `RLIMIT_CORE=0`, `mlock` (`LimitMEMLOCK=64M`), LUKS2/ephemeral swap | Redaction `proptest`, RAG 50k (`0.0%` leak), Day-1 SSM test |
| `D` DoS | OCR/meeting/loop exhaustion, wake-storm, last-OWNER deletion, 1 dead YubiKey | GPU semaphore, cgroup v2, `tmpfs 4G` (1 dev / 2 B2B), RAM arbiter `503` (critical exemptions), route rate limits, `trg_users_keep_last_owner_*`, TUF 2-of-3 | Quota/load tests, 10 s SQLCipher stress, trigger tests |
| `E` Elevation | Sandbox escape, `ADMIN` modifying `OWNER`, SSRF, recipient swap in `APPROVE_EDITED` | `bwrap`+AppArmor+`seccomp`+cgroup v2, 4-role RBAC, `SafeHttpClient` 6 profiles, HTTP `422` RFC 7396 | Kernel sandbox test, DAST RBAC/IDOR, SSRF tests, test `9c` |

ISO traceability (F4.0 B2B readiness):
- **ISO/IEC 27001:2022:** `A.5.15`/`A.8.3` (RBAC, `ScopedUserCtx`), `A.8.15`/`A.8.16` (chained audit, `RedactingJsonLayer`, `/metrics`), `A.8.24` (BIP-39/HKDF/SQLCipher/AES-GCM/`ES256`), `A.8.13`/`A.8.25` (`restic` 3-2-1, 5 CI gates, SBOM, pre-GA pentest).
- **ISO/IEC 42001:2023:** `A.6.2`/`A.7.3` (`models.lock.json`, CC0 datasets, `DeepEval`, `GLiNER2`), `A.8.2`/`A.9.3` (AI Act Art. 50 notices, `AudioSeal`+`c2pa`, HITL L3 `ES256`, kill-switch), `A.10.3` (`cloud_byo` default off UE+ZDR, 100% BYO-OAuth).

## 6. Release DAST Checklist (`dast_real_endpoints.py`)

Run against the **release** binary after stopping debug `:8081` and scrubbing QA secrets:

- [ ] `GET`/`POST` `/test/agent-turn` returns **HTTP `404`**.
- [ ] `POST` `/v1/chat/completions` returns **HTTP `404`**.
- [ ] Zero `Set-Cookie` headers across all endpoints (cookies strictly forbidden).
- [ ] Zero permissive CORS headers (`Access-Control-Allow-Origin` absent; CORS disabled by default).
- [ ] Security headers present on responses: `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `Strict-Transport-Security`.
- [ ] `/healthz`, `/readyz`, and `/metrics` bound strictly to `127.0.0.1:8445` (unreachable on external interfaces).
- [ ] Rate limits enforced: `/devices/pair <= 10/min/IP`, `/auth/refresh <= 30/min/device`, API `<= 120/min/session`.
- [ ] `/auth/refresh` succeeds with expired PASETO using Refresh Token + `ES256` PoP; rotated token reuse revokes token family.
- [ ] `confirm-sas` enforces 8-digit `server_confirm_otp` (TTL `120 s`, 1 attempt fail-closed).
- [ ] `APPROVE_EDITED` returns HTTP `422` for disallowed fields, CRLF, mutated recipients, and PII in `cloud_byo`/`search.query`/`pack-search.*`.
- [ ] `/l3/actions/{action_id}/reconcile` rejects unsigned/OIDC calls (`HTTP 403`) and transitions `UNKNOWN_EXTERNAL_OUTCOME` only to `EXECUTED` or `RECONCILED_NOT_EXECUTED`.
- [ ] `dr-challenge` / `dr-ack` enforces `client_prev_known_epoch <= restored_epoch_id + 16` unless explicitly overridden and audited.
- [ ] `/rgpd/subjects/*` accepts identifiers only in TLS JSON body (zero HMAC/PII in URL path or logs).
- [ ] F3+ `prod-worker-gpu` `:8444` requires TLS 1.3 **mTLS** (`--client-cert` / `--client-key` ephemeral certs) + SPKI pinning + Bearer token (`401`/TLS reject without either).
