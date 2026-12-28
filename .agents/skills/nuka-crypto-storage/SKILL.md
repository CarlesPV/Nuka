---
name: nuka-crypto-storage
description: >-
  Manages Nuka v5.4.0 cryptographic primitives (BIP-39 NFKD, HKDF-SHA256
  nuka-<domain>-v1\0 hierarchy, AES-256-GCM, STREAM NUKB, ES256 DER low-S,
  PASETO v4.public, TUF 2-of-3 CRL), dual SQLCipher storage (21+6 tables),
  copy-to-temp rekey, REENCRYPT_ALL, NUKT tombstones, and DR recovery epochs.
  Use when designing or editing nuka-infra-common (crypto/ota),
  nuka-adapters-sqlcipher, SQL DDL/triggers, key rotation, or audit sealing.
---

# Nuka Crypto and Storage (`nuka-crypto-storage`)

Owns cryptographic correctness and dual-DB SQLCipher durability across `core/nuka-infra-common` (`crypto`, `ota`) and `core/nuka-adapters-sqlcipher`.

## Scope and Boundaries

- **Owns:** BIP-39/HKDF key hierarchy (`nuka-<domain>-v1\0`), `app_aead_kek` decoupling, AEAD columns, `STREAM` (`NUKB`), `ES256` DER low-S on RFC 8785 JCS (0 `float`), split Ed25519 keys, direct `PASETO v4.public` (`ed25519-dalek 3.0` + `base64`, 0 `pasetors`/`orion`), QR PoP/SAS/`server_confirm_otp`, TUF `2-of-3` + CRL, dual SQLCipher DDLs (`21+2` & `6+2`), PRAGMAs, `rekey`, `REENCRYPT_ALL`, `NUKT`, `audit_epoch_seals`, and `dr-challenge`/`dr-ack`.
- **Does NOT own:** Axum routes/WSS/MCP brokers (`nuka-rust-core`), `SafeHttpClient` (`nuka-rust-core`), Python workers/ONNX (`nuka-ai-python-voice`), Linux AppArmor/cgroup/restic scripts (`nuka-devsecops-infra`), or independent crypto/security audits (`nuka-cybersecurity`).

## Mandatory Workflow

1. **Enforce Canonical Domain Tags:** Follow [crypto-domains-and-aad.md](./references/crypto-domains-and-aad.md) for every HKDF `info`, `AAD`, and signature prefix (`nuka-<domain>-v1\0`, big-endian, length-prefixed `lp(s) = u32_be(len) || s`). Keep `app_aead_kek` decoupled from `sqlcipher_key_epoch`.
2. **Preserve Dual-DB Isolation:** Apply [dual-db-ddl-invariants.md](./references/dual-db-ddl-invariants.md) for `nuka_vault.db` (`21+2`) and `nuka_ephemeral.db` (`6+2`), zero cross-DB FKs, composite FKs (`owner_user_id`, `is_tainted`), triggers, PRAGMA order, `70.3 MiB` cache, and `sqlite3_soft_heap_limit64(96 MiB)`.
3. **Implement Crash-Safe Rotation and Recovery:** Follow [rekey-and-nukt.md](./references/rekey-and-nukt.md) for copy-to-temp `rekey` with `{epoch, epoch+1}` probe, `REENCRYPT_ALL` disk budget, big-endian `NUKT` tombstones, `audit_epoch_seals PK(tenant_id, epoch_id)` sentinel `0`, and `dr-ack <= restored_epoch_id + 16`.
4. **Lint SQL Determinism:** Run [lint_sql_no_clock.py](./scripts/lint_sql_no_clock.py) on `.sql` and Rust storage files to block non-deterministic SQL clock functions.
5. **Test Against Real SQLCipher:** Validate changes with `bundled-sqlcipher-vendored-openssl,fts5,sqlite-vec` (`rusqlite 0.44.0`, bundled `SQLCipher 4.21.0 / SQLite 3.54.1` tracked by `blk-89a688`, target `4.22.0 / 3.55.0`; `sqlite-vec 0.1.9` `xRename = 0`; `sqlcipher-src` scoped SPDX `"blessing", "WTFPL"` in `deny.toml`). Never treat `ci-system-sqlite` as crypto verification.
6. **Hand Off to Gates 3-5:** Never audit your own crypto or DDL. Route to `nuka-cybersecurity`, `nuka-qa-testing` (fuzzers, `proptest`), and `nuka-code-docs`.

## Reference Guides and Scripts

- [crypto-domains-and-aad.md](./references/crypto-domains-and-aad.md): BIP-39 NFKD -> HKDF-SHA256 hierarchy, all `nuka-<domain>-v1\0` tags, `STREAM` (`NUKB`), `ES256` DER low-S / JCS 0-float, Ed25519 split keys, direct `PASETO v4.public` (`ed25519-dalek 3.0`), QR/SAS/OTP, and TUF `2-of-3` + CRL.
- [dual-db-ddl-invariants.md](./references/dual-db-ddl-invariants.md): `21+2` vault and `6+2` ephemeral table lists, composite FKs, triggers, `after_connect` PRAGMAs, `vec0`/`FTS5` `rowid` anchoring, and `70.3 MiB` / `96 MiB` memory bounds.
- [rekey-and-nukt.md](./references/rekey-and-nukt.md): Copy-to-temp `rekey`, `{epoch, epoch+1}` probe, `REENCRYPT_ALL` Runbook 2 disk budget, `NUKT` binary layout, `audit_epoch_seals`, and `dr-challenge`/`dr-ack`.
- [lint_sql_no_clock.py](./scripts/lint_sql_no_clock.py): Python 3 scanner blocking `CURRENT_TIMESTAMP`, `datetime('now')`, `unixepoch()`, `strftime(...,'now')`, and related SQL clock functions.

## Verification Checklist

- [ ] Every HKDF `info`, `AAD`, and signature tag matches `nuka-<domain>-v1\0` (big-endian, length-prefixed).
- [ ] `app_aead_kek` never depends on `sqlcipher_key_epoch`; `sqlcipher_vault_kek` stays stable across `rekey`.
- [ ] Zero `float` types accepted in RFC 8785 JCS; `ES256` enforces ASN.1 DER *low-S* (including `REJECT`, `INQUIRY`, `reconcile`).
- [ ] Zero cross-DB foreign keys between `nuka_vault.db` and `nuka_ephemeral.db`; `ScopedUserCtx` required on every vault query.
- [ ] Zero SQL clock functions in DDL/queries; all timestamps injected from `trait Clock` (RFC 3339 UTC).
- [ ] `open_strict_0600` (`O_NOFOLLOW`) used for secret/key files; `subtle::ConstantTimeEq` used for OTP/PASETO/HMAC comparisons; `nuka_ephemeral.db*` and `nuka_ephemeral.db.key` excluded from backups.
