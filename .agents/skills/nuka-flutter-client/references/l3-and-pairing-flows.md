# L3 Approval, Reconciliation, and Pairing Flows (Nuka v5.4.0)

Source of truth: `docs/03_Documento_de_Arquitectura.md` sections 6.1, 6.2, and 6.3.

## 1. QR PoP + SAS 6-Digit + `server_confirm_otp` Pairing

1. **QR Scan:** Server QR contains `{ "v": 1, "tenant_id", "server_url", "spki_sha256_primary", "spki_sha256_backup", "bootstrap_token", "server_ed25519_paseto_pubkey", "server_ed25519_audit_pubkey", "auth_epoch", "audit_key_epoch" }`.
   - `bootstrap_token`: CSPRNG `>= 128 bit`, TTL `60 s`, 1-use atomic, max 3 attempts on `/devices/pair`, rate limit `<= 10 req/min/IP`.
   - **`server_confirm_otp` (8 digits, TTL `120 s`):** Shown ONLY on server console/UI, **never embedded in QR**.
2. **SPKI Check + Key Generation:** Verify TLS handshake SPKI matches `spki_sha256_primary`/`backup`. Generate non-exportable P-256 key with `attestationChallenge = SHA-256("nuka-attest-v1\0" || length_prefixed(...))`.
3. **Register (`POST /api/v1/devices/pair`):** Sign `ES256` DER *low-S* PoP over `SHA-256("nuka-pair-v1\0" || length_prefixed(...))`. Server leaves device in `PENDING_SAS_CONFIRMATION` (no PASETO yet).
4. **Out-of-Band SAS + OTP (`POST /api/v1/devices/{id}/confirm-sas`):**
   - Compute `sas_code_6 = format!("{:06}", u32_be(SHA-256("nuka-sas-v1\0" || ... || spki_sha256_primary || server_ed25519_paseto_pubkey || server_ed25519_audit_pubkey || device_pubkey_spki_der)[0..4]) % 1_000_000)`.
   - User visually confirms `sas_code_6` matches server and enters `server_confirm_otp`.
   - Sign `ES256` DER *low-S* over `SHA-256("nuka-confirm-sas-v1\0" || ... || sas_code_6 || server_confirm_otp)`. **1 attempt fail-closed** (any failure destroys token + OTP). Success sets `pairing_state = 'ACTIVE'`, `host_spki_confirmed = 1`.
5. **Key Rotation (`POST /api/v1/devices/{id}/rotate-key`):** Dual `ES256` signature (old + new key) over `"nuka-rotate-key-v1\0"`.

## 2. L3 Verification & Signing (`approvals_inbox/`)

1. **Local Hash Verification Before Enabling Approve:** Compute `SHA-256(RFC8785_JCS(canonical_args))` locally in Dart and assert equality with `original_canonical_args_sha256`. Reject any JSON containing `float` (only `string`, `integer`, `boolean`, `null`, `array`, `object` allowed).
2. **Always-Visible Security UI:**
   - `TAINTED` / external source banner (incl. elevated `search.query`).
   - **Punycode / confusables:** Always display `target_ascii_punycode` (`xn--...`) alongside warning when imitating a known domain.
   - `llm.escalate_cloud_byo` card (F2 *Should*): redacted entity summary, expandable redacted prompt viewer, TTL `<= 15 min`.
3. **RFC 7396 Edit Diff (`APPROVE_EDITED`):** Only edit fields declared in server `editable_fields_json` (`{type, max_len, pattern}`); recipients/attendees/attachments are immutable. Compute `effective_canonical_args_sha256 = SHA-256(JCS(merge_rfc7396(original, edited_payload)))`. Server returns `HTTP 422` on CRLF/header injection, dangerous URIs, immutable field changes, schema failures, or PII inside `llm.escalate_cloud_byo` / `search.query` / `pack-search.*`.
4. **Resolution Signature (`POST /api/v1/l3/actions/{action_id}/resolve`):** Sign `SHA-256("nuka-l3-approval-v1\0" || RFC8785_JCS(payload_without_sig))` for `APPROVE`, `APPROVE_EDITED`, **and `REJECT`** (`effective_canonical_args_sha256 = original_canonical_args_sha256` on `REJECT`). Respect `|server_now - client_timestamp| <= 300 s`.
5. **`INQUIRY` Subflow (`L3_INQUIRY_REQUIRED`):** User answers `inquiry_prompt` / `required_fields`, signed with **`"nuka-l3-inquiry-v1\0"`** via `POST .../inquiry-response`. Backend runs Barrier 1, rotates `challenge_nonce`, and keeps `status = 'PENDING_REVIEW'`, `decision = NULL` until final decision.
6. **`UNKNOWN_EXTERNAL_OUTCOME` Reconciliation:** Never blind-retry L3 actions after a crash/lease expiry (`120 s` default lease). Present manual reconcile card calling `POST /api/v1/l3/actions/{action_id}/reconcile` with `reconciled_outcome IN ('CONFIRMED_EXECUTED', 'CONFIRMED_NOT_EXECUTED')`, optional 0-PII `evidence_note_0pii`, and hardware `ES256` signature over **`"nuka-l3-reconcile-v1\0"`** (transitions to `EXECUTED` or `RECONCILED_NOT_EXECUTED`).

## 3. Audit Monotonicity & DR Recovery (`system_audit/`)

- Persist last verified `(epoch_id, max_id, entry_mac)` and `server_ed25519_audit_pubkey` inside `AndroidKeyStore`/DPAPI-encrypted storage.
- Verify `audit_checkpoint` (`"nuka-audit-ckpt-v1\0"`) and `audit_epoch_seals` (`"nuka-audit-seal-v1\0"`). Alert immediately on epoch/ID regression or MAC mismatch.
- **`dr-challenge` / `dr-ack` (two-step DR recovery):**
  1. Read `GET /api/v1/audit/epochs` (read-only).
  2. Call `POST /api/v1/audit/dr-challenge` with `client_prev_known_epoch` -> server checks `<= restored_epoch_id + 16`, issues single-use `dr_challenge_nonce` (5 min TTL).
  3. Call `POST /api/v1/audit/dr-ack` with `ES256` DER *low-S* signature over `SHA-256("nuka-dr-ack-v1\0" || RFC8785_JCS({ v: 1, tenant_id, restored_epoch_id, client_prev_known_epoch, new_epoch_id, dr_challenge_nonce, client_timestamp }))`.
