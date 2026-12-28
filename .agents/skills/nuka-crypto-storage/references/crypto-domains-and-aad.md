# Cryptographic Domains, Key Hierarchy, and AAD (`nuka-crypto-storage`)

Implements the unified `nuka-<domain>-v1\0` standard from `DOC-ARQ-003` Section 5.1-5.2, Section 6.2-6.3 and `DOC-ING-004` Section 6.1. All integers are **big-endian** (`u16_be`, `u32_be`, `u64_be`) and variable strings are **length-prefixed** (`lp(s) = u32_be(len(s_utf8)) || s_utf8`).

Libraries (`nuka-infra-common` features `crypto`, `ota`): RustCrypto (`aes-gcm`, `p256`, `ed25519-dalek 3.0`, `hmac`, `sha2`, `hkdf`, `zeroize`, `subtle` [`ConstantTimeEq` for all OTP/PASETO/HMAC/token comparisons]), `ring` (`pbkdf2`, `SystemRandom`), `bip39`, `base64` (direct `PASETO v4.public` on `ed25519-dalek`, 0 `pasetors`/`orion`), `x509-parser`, `serde_json_canonicalizer 0.4.1`, `open_strict_0600` (`O_NOFOLLOW`) for secret/key files.

## Root Seed and HKDF-SHA256 Key Hierarchy (`L = 32 B`)

- **Seed (512-bit):** `seed_512 = PBKDF2-HMAC-SHA512(NFKD(mnemonic), "mnemonic" || NFKD(passphrase), 2048)`
- **Tenant Salt (32 B):** `tenant_salt = SHA-256("nuka-tenant-salt-v1\0" || lp(tenant_id))`

| Derived Key (`32 B`) | `IKM` | `salt` | Exact `info` (`nuka-<domain>-v1\0`) | Rotation & Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `sqlcipher_vault_kek` | `seed_512` | `tenant_salt` | `"nuka-sqlcipher-vault-kek-v1\0"` | Stable per BIP-39 seed. Wraps `vault_header.json` and derives `sqlcipher_dek` for any epoch (probed in DR via `--max-epoch`). |
| `sqlcipher_dek` | `sqlcipher_vault_kek` | `tenant_salt` | `"nuka-sqlcipher-dek-v1\0" \|\| u32_be(sqlcipher_key_epoch)` | Rotates on copy-to-temp `PRAGMA rekey`. Probed deterministically in DR (`1..max_epoch`). |
| `app_aead_kek` | `seed_512` | `tenant_salt` | `"nuka-app-aead-kek-v1\0"` | **Decoupled from `sqlcipher_key_epoch`.** Rotates only with a new BIP-39 seed (`REENCRYPT_ALL`). Wraps `tenant_keys.wrapped_dek_enc` and encrypts `tombstones_ledger.enc`. |
| `blob_key` (`STREAM`) | `DEK(key_version)` | `blob_id_16B` | `"nuka-stream-blob-v1\0" \|\| lp(tenant_id) \|\| u32_be(key_version)` | Unique AES-256-GCM subkey per `NUKB` blob (0 nonce collision risk). |
| `blind_index_key` | `seed_512` | `tenant_salt` | `"nuka-blind-idx-v1\0" \|\| u32_be(blind_key_version)` | HMAC-SHA256 ARSOLP lookup; prior versions retained as `BLIND_INDEX_LOOKUP_ONLY <= 3 yr`. |
| `audit_hmac_key` | `seed_512` | `tenant_salt` | `"nuka-audit-hmac-v1\0" \|\| u32_be(audit_key_epoch)` | HMAC chain over `security_audit_logs` (`GENESIS` = 64 zeros). |
| `server_ed25519_paseto` | `seed_512` | `tenant_salt` | `"nuka-ed25519-paseto-v1\0" \|\| u32_be(auth_epoch)` | Split Ed25519 key for `PASETO v4.public` (`exp <= 15 min`). |
| `server_ed25519_audit` | `seed_512` | `tenant_salt` | `"nuka-ed25519-audit-v1\0" \|\| u32_be(audit_key_epoch)` | Split Ed25519 key solely for `audit_checkpoint`, `audit_epoch_seals`, and `NUKT` manifest (cross-signed on rotation). |
| `sqlcipher_ephemeral_key` | CSPRNG 256-bit | N/A | N/A (never derived from BIP-39) | Rotates every 24 h (copy-to-temp `rekey`) or destroyed on Art. 17 purge. |

## AEAD Columns and `STREAM` (`NUKB`) Format

- **DB Columns `*_enc`:** `nonce(12B CSPRNG) || ciphertext || tag(16B)` (AES-256-GCM) with `DEK(key_version)`:
  `AAD = "nuka-aad-v1\0" || lp(tenant_id) || lp(table) || lp(row_id) || lp(column) || u32_be(key_version)` (`row_id` = `chunk_id` in RAG tables).
- **`tenant_keys.wrapped_dek_enc`:** Wrapped with `app_aead_kek` (never self-wrapped):
  `AAD = "nuka-dek-wrap-v1\0" || lp(tenant_id) || u32_be(key_version) || lp(key_purpose)`.
- **`vault_header.json`:** Wrapped with `sqlcipher_vault_kek`:
  `AAD = "nuka-vault-hdr-v1\0" || lp(tenant_id) || u32_be(sqlcipher_key_epoch) || u32_be(auth_epoch) || u32_be(audit_key_epoch) || u32_be(blind_key_version)` (blocks epoch downgrade).
- **`tombstones_ledger.enc` (`NUKT`):** Encrypted per-record with `app_aead_kek`, fresh 12 B CSPRNG nonce:
  `AAD = "nuka-tombstones-v1\0" || lp(tenant_id) || u64_be(record_seq) || prev_record_sha256(32B)`.
- **`STREAM` Disk Blobs (`NUKB`, 64 KiB chunks):**
  - Header: `magic("NUKB") || ver(u16_be=1) || key_version(u32_be) || blob_id(16B CSPRNG) || nonce_prefix(4B CSPRNG) || chunk_size(u32_be=65536)`.
  - Chunk nonce (12 B): `nonce_prefix(4B) || u64_be(chunk_index)`.
  - Chunk AAD: `full_header || u64_be(chunk_index) || is_final(u8)` (blocks truncation and reordering).

## Complete Signature Domain Tag Registry (`ES256` DER low-S & Ed25519)

All JCS payloads use `RFC 8785` (`serde_json_canonicalizer 0.4.1`) and **forbid `float`** (only `string`, `integer`, `boolean`, `null`, `array`, `object`). Rust (`p256`) rejects *high-S* and non-canonical DER.

| Domain Tag | Signer / Flow | Payload Hashed with `SHA-256(tag \|\| body)` |
| :--- | :--- | :--- |
| `"nuka-attest-v1\0"` | Device attestation challenge | `lp(tenant_id) \|\| lp(server_url) \|\| u32_be(auth_epoch) \|\| lp(bootstrap_token)` |
| `"nuka-pair-v1\0"` | QR PoP (`POST /devices/pair`) | Same as `attest` + `lp(device_pubkey_spki_der)` |
| `"nuka-sas-v1\0"` | 6-digit SAS derivation | `lp(tenant_id) \|\| lp(bootstrap_token) \|\| lp(spki_sha256_primary) \|\| lp(paseto_pub) \|\| lp(audit_pub) \|\| lp(device_spki_der)` -> `u32_be(hash[0..4]) % 1_000_000` |
| `"nuka-confirm-sas-v1\0"` | `POST /devices/{id}/confirm-sas` | `lp(device_id) \|\| lp(bootstrap_token) \|\| sas_code_6 \|\| server_confirm_otp` (8-digit OTP, TTL `120 s`, never in QR, **1 attempt fail-closed**) |
| `"nuka-refresh-pop-v1\0"` | `POST /auth/refresh` (TTL `30 d`) | `JCS({ v, tenant_id, device_id, session_id, refresh_token_sha256_hex, client_timestamp })` |
| `"nuka-rotate-key-v1\0"` | `POST /devices/{id}/rotate-key` | Dual `ES256` (old + new) on `JCS({ v, tenant_id, device_id, old_pubkey_spki_sha256, new_pubkey_spki_sha256, attestation_challenge_hex, client_timestamp })` |
| `"nuka-l3-approval-v1\0"` | L3 `APPROVE`/`APPROVE_EDITED`/`REJECT` | `JCS(resolution_without_sig)` |
| `"nuka-l3-inquiry-v1\0"` | `INQUIRY` response | `JCS({ v, tenant_id, action_id, device_id, challenge_nonce, inquiry_response, client_timestamp })` |
| `"nuka-l3-reconcile-v1\0"` | `POST /l3/actions/{id}/reconcile` | `JCS({ v, tenant_id, action_id, device_id, execution_lease_id, external_idempotency_key, reconciled_outcome, evidence_note_0pii, client_timestamp })` |
| `"nuka-crl-policy-v1\0"` | Air-gap `tenants.crl_max_age_days` | `JCS({ v, tenant_id, owner_device_id, crl_max_age_days, effective_from, reason_code, client_timestamp })` (`1..180`) |
| `"nuka-arsolp-dual-v1\0"` | Dual `AUDITOR`+`OWNER` ARSOLP | Dual `ES256` on `JCS({ v, tenant_id, request_id, operation, subject_hmac_sha256, scope_classifications, auditor_device_id, owner_device_id, client_timestamp })` |
| `"nuka-dr-ack-v1\0"` | `POST /audit/dr-ack` | `JCS({ v, tenant_id, restored_epoch_id, client_prev_known_epoch, new_epoch_id, dr_challenge_nonce, client_timestamp })` |
| `"nuka-boot-unlock-v1\0"` | Pre-boot `:8446 REMOTE_ES256` | `nonce_32B \|\| u64_be(unix_ts_utc) \|\| host_spki_sha256_32B \|\| lp(tenant_id)` (TTL `<= 60 s`) |
| `"nuka-audit-ckpt-v1\0"` | Ed25519 `audit_checkpoint` | `JCS(checkpoint_without_sig)` |
| `"nuka-audit-seal-v1\0"` | Ed25519 `audit_epoch_seals` | `JCS(seal_without_sig)` |

## `PASETO v4.public` and TUF `2-of-3` Delegated CRL

- **PASETO (`v4.public` direct on `ed25519-dalek 3.0` + `base64`, 0 `pasetors`/`orion`, deterministic `Clock`):** Signed by `server_ed25519_paseto` (`verify_strict`), `exp <= 15 min`, claims `iss`/`aud`/`sub`/`tenant_id`/`device_id`/`session_id`/`auth_epoch`/`jti`/`iat`/`nbf`/`exp`. Refresh family TTL `30 d` (SHA-256 of 256b CSPRNG, max 3 sessions/device, reuse revokes family).
- **TUF `2-of-3` Root + CRL (F4.0):** Air-gapped root ceremony with **2-of-3 quorum across 3 hardware YubiKeys** in separate physical locations. Annually delegates `crl_signer_ed25519` (`crl_delegation.json`) to sign `android_crl_bundle.json` (`max_age_days <= 30` default; up to `180 d` B2B air-gap via signed `nuka-crl-policy-v1\0` + `nuka-server admin import-crl <bundle>`).
- **Attestation Tiers:** `STRONGBOX`, `TEE`, `TPM2` (+ reserved gated-off `APPLE_APP_ATTEST`, `SECURE_ENCLAVE`); `SOFTWARE_AUDIT` always blocked from L3. CRL statuses: `VERIFIED_OFFLINE_CRL` (required in F4.0 B2B), `UNVERIFIED_OFFLINE` (personal F0-F3 only), `REVOKED` (immediate block).
