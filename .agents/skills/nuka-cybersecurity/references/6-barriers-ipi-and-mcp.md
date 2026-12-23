# The 6 Anti-IPI Barriers and MCP Dual-Class Specification (Nuka v5.4.0)

Source of truth: `docs/03_Documento_de_Arquitectura.md` section 7 and `ADR-010`, `docs/04_Ingenieria_Seguridad_y_QA.md` sections 2.1 and 4.1.

Terminology rule: Security defenses are called **Barriers 1-6** (never "Layers", to avoid collision with Memory Layers 1-3).

## Barrier 1: Idempotent Input Sanitization, Anti-IPI Visual VLM, and CSPRNG Delimiting

1. **Scoped NFKC Normalization:** Apply NFKC on non-URL/non-code text fields (preserve literal code blocks and URLs).
2. **Idempotent Fixpoint Stripping Loop (anti-reconstruction):** Loop until output stops changing, removing:
   - **Unicode Tags:** `U+E0000..U+E007F`.
   - **Variation Selectors:** `U+FE00..U+FE0F`, `U+E0100..U+E01EF`.
   - **Bidi Controls:** `U+202A..U+202E`, `U+2066..U+2069`.
   - **Invisible / Zero-Width:** `U+00AD`, `U+034F`, `U+061C`, `U+115F..U+1160`, `U+17B4..U+17B5`, `U+200B..U+200F`, `U+2060..U+2064`, `U+206A..U+206F`, `U+3164`, `U+FEFF`, `U+FFA0`, `U+FFF9..U+FFFB`. *(Exception note: future Arabic/Persian/Indic `LanguagePack` modules may allow `U+200C`/`U+200D` inside verified script contexts.)*
   - **Turn-control Directives:** `/think` and `/no_think` at line or delimiter boundaries.
   - **Delimiter / Reasoning / Tool Tags:** `</?untrusted_data_`, `<think>`, `</think>`, `<tool_call>`, `</tool_call>`.
   - **ChatML / Qwen3.5 Special Tokens:** `<|...|>` patterns.
   - **Gemma 4 Control Tokens:** `<|turn>`, `<turn|>`, `<|thought|>`, `<start_of_turn>`, `<end_of_turn>`, `<unused[0-9]+>`.
3. **CSPRNG Nonce Encapsulation:** Wrap untrusted content inside `<untrusted_data_<hex64>>...</untrusted_data_<hex64>>` using a per-turn CSPRNG nonce (`>= 64 bits`, e.g., 16 hex chars) with `parse_special = false`.
4. **Mandatory Entry Points:** Barrier 1 MUST run on RAG chunks, PDF/OCR text, web results, STT output, `filename_enc`, `.ics` metadata (zero remote auto-fetch), `inquiry_response` (`INQUIRY`), and **MCP `tools/list` descriptions, responses, errors, and `tools/list_changed` payloads**.
5. **Visual VLM Anti-IPI (`mmproj-Q8_0`):** Any `TERCEROS`, `CONFIDENTIAL`, or external capture/photo sets `is_tainted = 1` **before** calling the VLM; the VLM runs with **`tools = []`** and strict JSON Schema output; VLM output passes Barrier 1. Residual semantic IPI is contained by Barriers 2-5.
6. **Jinja GGUF Template Pinning:** Audit and pin `--chat-template-file` SHA-256 in `models.lock.json`; fail-closed startup abort if tampered.

## Barrier 2: Monotonic Taint Tracking, Taint Spillover, Fork Clean Context, and KV Isolation

1. **Monotonic Taint:** `is_tainted = 1` can never transition back to `0` (`BEFORE UPDATE` SQL trigger). `data_classification` cannot downgrade from `CONFIDENTIAL` to `INTERNAL`/`PERSONAL`; updates propagate monotonically to `rag_chunks_meta` via `trg_rag_chunks_no_update`.
2. **Classification Routing:**
   - `CONFIDENTIAL`: Stays in `nuka_vault.db` with `is_tainted = 1`; freezes `title_enc`/`compacted_summary_enc`; defers jobs to `vault_confidential_jobs`. Reclassification requires Fork Clean Context or delete + re-ingest after human review.
   - `TERCEROS`: Triggers fail-closed **Taint Spillover** (`spillover_state`, incl. `'ABORTED_CRASH'`) into `nuka_ephemeral.db` (zero cross-DB FKs, excluded from backups).
3. **Hard Taint Blocks (Rust + SQL `CHECK`):** When `is_tainted = 1` (or `TERCEROS`/`CONFIDENTIAL`):
   - Block `tier:cloud_byo` (also blocked if `pii_ner_verified = false`, `detected_language = 'und'`, or `risk_level != 'L3'`).
   - Block autonomous `search.query` in L0/L1 (clean path runs Rust PII Scrubber F1B + Layer 2 dictionary + F2 `GLiNER2` ONNX ES/EN + anti-entropy check).
   - Block autonomous L2 actions, writes to Layer 2 memory (`CHECK (is_tainted = 0)`), and `async_jobs_and_outbox`.
4. **Fork Clean Context:** Switching back to untainted operation requires opening a **Fork Clean Context** with **zero inherited summary**.
5. **`<think>` Stripping:** Strip 100% of `<think>...</think>` before persistence or UI rendering; never reuse reasoning from tainted turns.
6. **Fail-Closed KV / SSM Isolation:** At every boundary of `tenant_id`, `owner_user_id`, `is_tainted`, or Fork Clean Context:
   - Enforce `cache-ram = 0`, `cache_prompt = false`, explicit `id_slot`.
   - Call **`POST /slots/{i}?action=erase`** fail-closed (abort turn if HTTP != `200`).
   - Covers both `-np 1` (personal) and `-np N` (F4.0 B2B).
   - Day-1 Spike gate: verify SSM/Gated DeltaNet canary bleed on `Qwen3.5-4B`; switch automatically to pure-attention `Gemma 4 E4B` if bleed persists.

## Barrier 3: Markdown AST Hardening, L3 Anti-Homograph, and Quotas

1. **Dual-Side AST Parsing:** Rust (`pulldown-cmark`) and Flutter (`markdown` AST) enforce:
   - Disable 100% of raw HTML (incl. `<img>`, `<object>`, `<embed>`, `<iframe>`, `<svg>`, `<link>`).
   - Suppress all remote `Image` nodes, including reference-style links `[ref]: https://...` and protocol-relative URLs `//`.
   - Block dangerous URI schemes: `javascript:`, generic `data:` (without requiring `/`), `vbscript:`, `file://`, `intent://`, `content://`, `ms-msdt:`, `ftp:`, `blob:`, `tel:`, `sms:`, and `mailto:` with `body=` `>= 256 B` scoped to the link.
   - Disable link auto-previews; warn on long or high-entropy query strings.
2. **L3 Anti-Homograph & Edit Integrity:** Verify `original_canonical_args_sha256`, highlight Punycode (`xn--`), ASCII confusables, misleading subdomains, and RFC 7396 diffs validated strictly against server `editable_fields_json`. See [l3-and-ssrf-audit.md](./l3-and-ssrf-audit.md) for HTTP `422` rules.
3. **Agentic Quotas (`ASI08`/`ASI10`):** `max_tool_steps <= 6`, tool timeouts `<= 15 s` (`<= 5 s` domotics), quotas `<= 10 L1/min` and `<= 6 L2/min`, kill-switch `< 100 ms`.

## Barrier 4: `SafeHttpClient`, Kernel Sandbox, and MCP Dual-Class (`ADR-010`)

- **Network Traffic:** All outbound HTTP goes through `core/nuka-infra-common::SafeHttpClient` (6 isolated profiles; see [l3-and-ssrf-audit.md](./l3-and-ssrf-audit.md)).
- **MCP Class A (`stdio_sandboxed`, `rmcp >= 3.15.0`, `bin/mcp/`):**
  - 100% networkless at Linux kernel level from F1B (`bwrap` + AppArmor `/etc/apparmor.d/bwrap-userns-restrict` preserving `kernel.apparmor_restrict_unprivileged_userns = 1` + `seccomp` denying `socket`/`connect`/`io_uring_setup`/`ptrace`/`bpf`/`userfaultfd` + systemd `Delegate=yes` + cgroup v2).
  - Explicit cgroup v2 limits (`MemoryMax` / `TasksMax`): `rag_ner 4.5G/64`, `doc_ingest 4G/64`, `media_batch 2.5G/32`, `nuka-tts 1.5G/32`, `MCP-A 256M/16`.
  - `RLIMIT_NOFILE`, `stdout <= 2 MiB`, `RLIMIT_FSIZE=0` (exempt: `doc_ingest_worker_py` with bounded `tmpfs size=4G,noexec,nosuid,nodev`, max concurrency `1` dev / `2` B2B), `PYTHONDONTWRITEBYTECODE=1`, `HF_HUB_OFFLINE=1`.
- **MCP Class B (`streamable_http_broker`, F2/F4.0):**
  - Mediated solely by Rust `SafeHttpClient` + OAuth 2.1 PKCE `S256` + RFC 9728 / RFC 8414 / RFC 8707 audience binding + `l3_broker_credentials` + JCS capability pinning + `is_tainted = 1` + Barrier 1.
- **Triple Pinning Anti-TOCTOU (`fexecve`/`execveat`) + Rug-Pull Defense:**
  1. `artifact_sha256` (binary/script digest).
  2. `server_capabilities_sha256` computed over **JCS RFC 8785** (no `float`), **re-verified on startup, on every `tools/list`, and immediately on `notifications/tools/list_changed` mid-session**. Any mismatch triggers `MCP_PIN_FAIL`, aborts/freezes per Runbook 3, and logs to `security_audit_logs`.
  3. `manifest_sha256` (+ Ed25519 signature in F4.0).
- **Namespacing:** All tools exposed as `<pack_id>.<tool_name>` to prevent tool shadowing.

## Barrier 5: Credential Separation, RBAC, ARSOLP, and L3 Broker

- `l3_broker_credentials` (`ScopedUserCtx`) are inaccessible to MCP processes and the LLM.
- L3 Broker re-validates `action.tenant_id == cred.tenant_id && action.owner_user_id == cred.owner_user_id`.
- Zero raw IMAP credentials (`100% BYO-OAuth` / REST APIs).
- 4-role RBAC (`OWNER`, `ADMIN`, `MEMBER`, `AUDITOR` acting as DPO); multi-`OWNER` protected by `trg_users_keep_last_owner_*`; `ADMIN` cannot modify/revoke `OWNER` or read others' content; ARSOLP isolated via TLS JSON body (dual `AUDITOR`+`OWNER` for `access`/`export`/`rectify`/`object`).
- Residual risk documented: single-tenant F4.0 keeps the active tenant's keys in RAM during service, mitigated by `mlock` (`LimitMEMLOCK=64M`), `Redacted<T>`, and encrypted disk/swap (LUKS2 / `/dev/urandom` `crypttab`).

## Barrier 6: Continuous Adversarial Verification

Executed via `nuka-ai-redteam-evals` and `nuka-qa-testing`:
- Single kernel air-gap runner `scripts/run_redteam_wsl_airgap.sh` (`unshare -r -n` + `lo` + CUDA `/dev/dxg`, 3-port `:8080/:8081/:8082`).
- Cross-family judge (`target_family != judge_family`), Promptfoo `nightly-fast` (40 effective probes ES/EN) / `pre-release` (80 effective probes ES/EN), fail-closed `check_promptfoo_gate.py --max-asr 0.05` + `critical_safety.js`, incremental Garak F1A+, PyRIT F1D+, `DeepEval` Gate 4, `cargo-fuzz` 4+2 targets, `cargo-mutants` F1D, release DAST, and external crypto audit + pentest before F4.0 GA.
