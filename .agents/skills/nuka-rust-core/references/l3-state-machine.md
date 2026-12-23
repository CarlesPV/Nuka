# L0-L3 Autonomy Matrix and HITL L3 State Machine

Enforced **100% deterministically in Rust** (`nuka-domain` / `nuka-application`) plus SQLite triggers/CHECKs. The LLM can never lower `is_tainted`, bypass L3, or execute autonomous `search.query` when tainted.

## Autonomy Matrix (L0-L3)

| Level | Category | Clean (`is_tainted = 0`) | Under `TAINTED` (`is_tainted = 1`) |
| :---: | :--- | :--- | :--- |
| **L0** | Read-only / local lookup | Autonomous (Rust PII scrubber mandatory on `search.query`) | Local read only. `search.query` **blocked autonomously (0 L0/L1)**; requires signed L3 elevation with explicit `TAINTED` warning. |
| **L1** | Reversible internal ops | Autonomous | Local draft/tag/summary only (`ephem_action_message_queue` or `action_message_queue`, `ephem_async_jobs` or `vault_confidential_jobs`). Blocks `async_jobs_and_outbox` and Layer-2 memory writes. |
| **L2** | Safe domestic physical actions (`pack-domotics`) | Autonomous on strict whitelist: `light`, `scene`, `media_player`, `climate` (`16-28 C`), `tts`/Wyoming. **Excluded:** `lock`, `alarm_control_panel`, `cover`/garage, high-load `switch`, `camera`. | Automatically blocked and elevated to L3. |
| **L3** | External, destructive, or critical action | Requires human `ES256` DER low-S signature on RFC 8785 JCS (0 `float`) | Same, with explicit `TAINTED` banner and Punycode/diff verification. |

## L3 Action Queue States

Valid `status` enum (identical in `action_message_queue` and `ephem_action_message_queue`):
`PENDING_REVIEW`, `WAITING_DATA`, `EXECUTING_L3`, `EXECUTED`, `UNKNOWN_EXTERNAL_OUTCOME`, `RECONCILED_NOT_EXECUTED`, `REJECTED`, `EXPIRED`.

Valid `decision` enum: `NULL`, `APPROVE`, `APPROVE_EDITED`, `REJECT`. (`PROVIDE_DATA` is **never** stored in `decision`.)

### Transitions

1. **Creation -> `PENDING_REVIEW` (or `WAITING_DATA` if AI needs clarification):**
   - `decision IS NULL`. `ai_inquiry_enc IS NOT NULL` required for `WAITING_DATA`.
   - Default TTL: `<= 48 h` (standard drafts); **`<= 15 min`** (`llm.escalate_cloud_byo` and destructive/financial actions).
   - Blind push via `ntfy`: opaque `wake_id` (no `act_eph_`/`act_vlt_` prefix in push payload).
2. **`INQUIRY` Subflow (`WAITING_DATA -> PENDING_REVIEW`):**
   - Endpoint: `POST /api/v1/l3/actions/{action_id}/inquiry-response`.
   - Signed with `ES256` DER low-S using domain tag `"nuka-l3-inquiry-v1\0"`.
   - Response passes **Barrier 1**, persists encrypted in `inquiry_response_enc`, `inquiry_response_sig_es256`, `inquiry_answered_at`, writes 0-PII audit log, **rotates `challenge_nonce`** (new 32 B CSPRNG), and keeps **`decision = NULL`** until final approval/rejection.
3. **Human Rejection (`PENDING_REVIEW -> REJECTED`):**
   - `decision = 'REJECT'`, **still signed with `ES256` DER low-S** (`"nuka-l3-approval-v1\0"`) for uniform non-repudiation. Stores `original_canonical_args_sha256` in `effective_canonical_args_sha256`.
4. **Human Approval (`PENDING_REVIEW -> EXECUTING_L3`):**
   - `decision IN ('APPROVE','APPROVE_EDITED')`, signed with `"nuka-l3-approval-v1\0"`.
   - Acquires **read-lock** on revocation `RwLock` (serializing against `write-lock` on `revoke`/user disable to prevent cross-DB races on `act_eph_*`).
   - Re-checks `devices.revoked_at IS NULL`, `users.active = 1`, `host_spki_confirmed = 1`, `hardware_attestation_tier IN ('STRONGBOX','TEE','TPM2')`, and `crl_verification_status`: `VERIFIED_OFFLINE_CRL` (F0-F4.0) or `UNVERIFIED_OFFLINE` (personal F0-F3 only, **blocked in F4.0 B2B**). `SOFTWARE_AUDIT` and `REVOKED` always blocked.
   - Verifies clock skew `|server_now - client_timestamp| <= 300 s` and `expires_at > server_now` via `trait Clock`.
   - Verifies `action.tenant_id == cred.tenant_id && action.owner_user_id == cred.owner_user_id`, atomically consumes `challenge_nonce`, records `approved_by_device_id_snapshot`, sets `execution_lease_id`, `execution_started_at`, and `external_idempotency_key`.
   - **Lease duration:** **`120 s` default** (`30 s` fast APIs, `300 s` batch), heartbeat every **`T/3`**. (No dead `'APPROVED'` state.)
5. **Normal Completion (`EXECUTING_L3 -> EXECUTED`):** Broker finishes idempotently and logs 0-PII audit entry.
6. **Crash / Lease Expiry (`EXECUTING_L3 -> UNKNOWN_EXTERNAL_OUTCOME`):**
   - **NEVER auto-retry L3 actions.** On startup or lease expiry during execution, transition directly to `UNKNOWN_EXTERNAL_OUTCOME`.
7. **Signed Reconciliation (`UNKNOWN_EXTERNAL_OUTCOME -> EXECUTED | RECONCILED_NOT_EXECUTED`):**
   - Endpoint: `POST /api/v1/l3/actions/{action_id}/reconcile` (exempt from RAM `503`).
   - Operator verifies external state using `external_idempotency_key`, then signs `ES256` DER low-S with `"nuka-l3-reconcile-v1\0"`.
   - `CONFIRMED_EXECUTED` -> `EXECUTED`; `CONFIRMED_NOT_EXECUTED` -> `RECONCILED_NOT_EXECUTED`.
   - Persists all 4 `reconciled_*` columns (`reconciled_by_device_id_snapshot`, `reconciled_at`, `reconciled_outcome`, `reconcile_signature_es256`) while preserving original `decision` and `approval_signature_es256`. Enforced by SQL trigger `trg_*_reconcile_from_unknown`.

## `APPROVE_EDITED`: RFC 7396 & Differentiated `HTTP 422` Rules

- Server validates every key in `edited_payload` against authoritative `editable_fields_json` (`{field: {type, max_len, pattern}}`). Recipients, attendees, and attachments are **immutable**.
- Applies **JSON Merge Patch (RFC 7396)** and verifies `effective_canonical_args_sha256 == SHA-256(RFC8785_JCS(merge_rfc7396(original_args, edited_payload)))`.
- **Never mutate the payload after `ES256` signature.**
- **Reject with `HTTP 422` on ALL tools** for: CRLF / header injection, dangerous URIs (`javascript:`, `data:`, `vbscript:`, `file://`, `intent://`, `content://`, `ms-msdt:`, `ftp:`, `blob:`, `tel:`, `sms:`, `mailto:` with `body=` >= 256 B), immutable field edits, or `editable_fields_json` schema violations.
- **Reject with `HTTP 422` for PII (incl. F2 NER) STRICTLY on egress/non-recipient tools:** `llm.escalate_cloud_byo`, `search.query`, and `pack-search.*`. (Allows legitimate personal names/phones in private mail/calendar drafts.)

## `RwLock` Cross-DB Revocation Pattern

At startup (before opening `:8443`), preload `devices.revoked_at IS NOT NULL`, `users.active = 0`, `sessions.revoked_at IS NOT NULL`, and `tenants.auth_epoch` into an `RwLock`-guarded RAM cache.
- Revoke/user-disable takes **write-lock**, updates DB + RAM cache, aborts in-flight L3 resolutions, drops WSS sockets in `< 500 ms`, rotates affected `l3_broker_credentials` if needed, and advances `auth_epoch`.
- L3 resolution (`act_vlt_*` or `act_eph_*`) holds **read-lock** while checking validity and claiming `EXECUTING_L3`, preventing cross-DB TOCTOU.
- Prefix check: `act_vlt_*` must only resolve in `nuka_vault.db`; `act_eph_*` only in `nuka_ephemeral.db`.
