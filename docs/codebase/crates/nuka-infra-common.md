# Module: `nuka-infra-common` (`core/nuka-infra-common`)

- **Status:** `G4-PASS` (`#![deny(unsafe_code)]`, `crypto` + `http-client` features, direct `PASETO v4.public`, `SafeHttpClient` 6 profiles + strict IPv4-mapped IPv6 `::ffff:0:0/96` rejection + `.no_proxy()`/timeouts/`read_bounded_bytes`/custom header strip, `RedactingJsonLayer` w/ 32+ hex/API-key/field-name scrubbing, `NuktLedger`; `48` tests)
- **Owner Skill:** `nuka-crypto-storage`
- **Phase:** `F0` Step 3 (`c2pa`, `ota`, `otel` declared empty in F0-F3; activated in F4.0)
- **Requirements:** `RNF-07, RNF-08, RNF-09, RNF-13, RLEG-04, RLEG-05, RLEG-06`
- **ADRs:** `ADR-002`

## Responsibility
Shared cross-cutting infrastructure behind 5 orthogonal Cargo features (`default = []`): `crypto`, `http-client`, `c2pa`, `ota`, `otel`. Provides canonical domain-tagged cryptography, direct `PASETO v4.public` tokens, `NUKB` STREAM encryption, `NUKT` tombstones, X.509/CRL/TUF 2-of-3 verification, `SafeHttpClient` SSRF isolation, `RedactingJsonLayer`, and `SystemClock`. Never depends on adapters or packs.

## Key Interfaces & Entry Points
- `core/nuka-infra-common/src/lib.rs`: feature-gated module exports
- `core/nuka-infra-common/src/crypto/mod.rs`: `tags::*` (`nuka-<domain>-v1\0`), `lp_encode`, `CryptoError`, re-exports from `redaction`
- `core/nuka-infra-common/src/crypto/kdf.rs`: `hmac_sha256`, `derive_seed_512` (BIP-39 NFKD), `derive_tenant_salt`, `derive_sqlcipher_vault_kek`, `derive_sqlcipher_dek`, `derive_app_aead_kek`, `derive_blob_key`, `derive_blind_index_key`, `derive_audit_hmac_key`, `derive_server_ed25519_paseto_seed`, `derive_server_ed25519_audit_seed`, `create_audit_rotation_cross_sig`, `verify_audit_rotation_cross_sig`
- `core/nuka-infra-common/src/crypto/aead.rs`: `AadColumnContext`, `DekWrapContext`, `VaultHeaderEpochs`, `VaultHeader`, `encrypt_column_aead`, `decrypt_column_aead`, `wrap_dek`, `unwrap_dek`, `seal_vault_header`, `open_vault_header`
- `core/nuka-infra-common/src/crypto/stream.rs`: `NUKB_MAGIC`, `NUKB_VERSION`, `NUKB_DEFAULT_CHUNK_SIZE`, `NukbHeader`, `stream_encrypt`, `stream_decrypt`
- `core/nuka-infra-common/src/crypto/nukt.rs`: `NUKT_MAGIC`, `NUKT_VERSION`, `NuktManifest`, `NuktLedger` (`verify_and_read_records`, `from_verified_bytes` preserving exact raw bytes, nonces, `record_count`, `head_hash`, and per-record `blind_key_version`)
- `core/nuka-infra-common/src/crypto/signing.rs`: `P256Keypair`, `p1363_to_der_low_s`, `verify_es256_der_low_s`, `hash_domain_binary`, `hash_domain_jcs_no_float`, `build_attest_payload`, `build_pair_payload`, `derive_sas_code_6`, `build_confirm_sas_payload`, `validate_server_confirm_otp`, `build_boot_unlock_payload`, `validate_dr_ack_epoch_window`, `sign_domain_jcs_es256`, `verify_domain_jcs_es256`, `verify_dual_domain_jcs_es256`, `sign_domain_jcs_ed25519`, `verify_domain_jcs_ed25519`
- `core/nuka-infra-common/src/crypto/paseto.rs`: `MAX_PASETO_TTL_SECS`, `MAX_REFRESH_POP_SKEW_SECS`, `PasetoClaims`, `PasetoFooter`, `RefreshPopRequest`, `paseto_pae`, `issue_paseto_v4_public`, `verify_paseto_v4_public`, `hash_refresh_token`, `verify_refresh_pop`
- `core/nuka-infra-common/src/crypto/x509_crl.rs`: `DEFAULT_CRL_MAX_AGE_DAYS`, `MIN_CRL_MAX_AGE_DAYS`, `MAX_CRL_MAX_AGE_DAYS`, `CrlVerificationResult`, `TufRootManifest`, `CrlBundle`, `spki_sha256_from_x509_der`, `verify_tuf_2_of_3`, `validate_crl_max_age_policy`, `crl_bundle_signing_bytes`, `verify_crl_bundle`
- `core/nuka-infra-common/src/crypto/redaction.rs`: `constant_time_eq`, `mlock_slice`, `munlock_slice`, `disable_core_dumps`, `Redacted<T>`, `redact_log_text`, `RedactingJsonLayer<W>`
- `core/nuka-infra-common/src/http_client.rs`: `SafeHttpProfile` (6 isolated SSRF profiles), `SafeHttpConfig`, `WgClientIdentity`, `WgInternalTlsConfig`, `compute_spki_sha256_from_der`, `PinnedSpkiServerVerifier`, `SingleClientCertResolver`, `SafeHttpError`, `validate_ip_for_profile`, `validate_url_and_resolved_ip`, `validate_redirect_hop`, `default_security_headers`, `SafeHttpClient`
- `core/nuka-infra-common/src/system_clock.rs`: `SystemClock` implementing `nuka_ports::Clock`

## Dependencies & Forbidden Imports
- Allowed (`crypto`): `nuka-domain`, `nuka-ports`, `ring`, RustCrypto (`sha2`, `hmac`, `hkdf`, `aes-gcm`, `p256`, `ed25519-dalek` `3.0`, `bip39`), `x509-parser`, `subtle`, `zeroize`, `serde`, `serde_json`, `serde_json_canonicalizer`, `thiserror`, `unicode-normalization`, `base64`, `hex`, `regex`, `libc`, `tracing`, `tracing-subscriber`, `jiff`
- Allowed (`http-client`): `reqwest` (`rustls-no-provider`), `tokio-rustls` (`ring`), `rustls`, `webpki-roots`, `ring`, `x509-parser`, `subtle`, `zeroize`, `tokio`, `url`, `ipnet`, `thiserror`
- Forbidden: `pasetors`, `orion`, `aws-lc-*`, `ort`, adapters, packs (`c2pa` feature forbids `reqwest`, `openssl`)

## Invariants Enforced
- Domain tags match `nuka-<domain>-v1\0`; `app_aead_kek` is strictly decoupled from `sqlcipher_key_epoch`
- Direct `PASETO v4.public` on `ed25519-dalek 3.0` + `base64` (`0 pasetors`, `0 orion`, 0 CVEs under 7-day publish cooldown)
- `SafeHttpClient` enforces strict IPv4-mapped IPv6 (`::ffff:0:0/96`) rejection across all 6 profiles, HTTPS-only on strict profiles, CIDR/IP validation, and hop-by-hop redirect checks
- `WgInternalPinned` enforces strict fail-closed TLS 1.3 mTLS + leaf SPKI SHA-256 primary/backup pinning (strict DER, `UnixTime` validity window, constant-time compare, explicit `ring` TLS 1.3 signature verification, TLS 1.2 rejected, zeroized `WgClientIdentity` key, single-load `CertifiedKey::keys_match()`). `SafeHttpClient::new()` rejects missing/zeroed/mismatched `wg_tls` on `WgInternalPinned` and rejects `wg_tls: Some(...)` on non-`WgInternalPinned` profiles
- `Redacted<T>` masks `Debug`/`Display` as `[REDACTED]`; `RedactingJsonLayer` scrubs PEM blocks, BIP-39 seeds, 32+ char hex secrets, vendor API keys, sensitive JSON/tracing field names, tokens, and PII patterns
- Only `SystemClock` touches wall clock

## Tests & Gates
- TDD/proptest suites: `core/nuka-infra-common/tests/step3_crypto_tdd.rs`, `core/nuka-infra-common/tests/step3_http_client_tdd.rs`, `core/nuka-infra-common/tests/wg_mtls_spki_tdd.rs` (10 loopback TLS 1.3 mTLS + SPKI tests; plus `.proptest-regressions`)
- Deny check: `--no-default-features --features crypto,http-client` (F0-F3)
- Test count & measured coverage: `48` tests passing (target `>= 75%`)
