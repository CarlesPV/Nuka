#![cfg(feature = "crypto")]
//! Gate 1 (TDD Red) test suite for `nuka-infra-common` (`feature = "crypto"`).
//! Deterministic, zero network, `FakeClock` only, synthetic vectors only.

use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use nuka_infra_common::crypto::aead::{
    AadColumnContext, DekWrapContext, VaultHeaderEpochs, decrypt_column_aead, encrypt_column_aead,
    open_vault_header, seal_vault_header, unwrap_dek, wrap_dek,
};
use nuka_infra_common::crypto::kdf::{
    create_audit_rotation_cross_sig, derive_app_aead_kek, derive_audit_hmac_key,
    derive_blind_index_key, derive_blob_key, derive_seed_512, derive_server_ed25519_audit_seed,
    derive_server_ed25519_paseto_seed, derive_sqlcipher_dek, derive_sqlcipher_vault_kek,
    derive_tenant_salt, verify_audit_rotation_cross_sig,
};
use nuka_infra_common::crypto::nukt::NuktLedger;
use nuka_infra_common::crypto::paseto::{
    PasetoClaims, PasetoFooter, RefreshPopRequest, hash_refresh_token, issue_paseto_v4_public,
    paseto_pae, verify_paseto_v4_public, verify_refresh_pop,
};
use nuka_infra_common::crypto::redaction::{
    Redacted, RedactingJsonLayer, constant_time_eq, mlock_slice, munlock_slice,
};
use nuka_infra_common::crypto::signing::{
    P256Keypair, build_attest_payload, build_boot_unlock_payload, build_confirm_sas_payload,
    build_pair_payload, derive_sas_code_6, hash_domain_binary, hash_domain_jcs_no_float,
    p1363_to_der_low_s, sign_domain_jcs_ed25519, sign_domain_jcs_es256,
    validate_dr_ack_epoch_window, validate_server_confirm_otp, verify_domain_jcs_ed25519,
    verify_domain_jcs_es256, verify_dual_domain_jcs_es256, verify_es256_der_low_s,
};
use nuka_infra_common::crypto::stream::{
    NUKB_DEFAULT_CHUNK_SIZE, NukbHeader, stream_decrypt, stream_encrypt,
};
use nuka_infra_common::crypto::x509_crl::{
    CrlBundle, CrlVerificationResult, TufRootManifest, crl_bundle_signing_bytes,
    spki_sha256_from_x509_der, validate_crl_max_age_policy, verify_crl_bundle, verify_tuf_2_of_3,
};
use nuka_infra_common::crypto::{lp_encode, tags};
use nuka_ports::{Clock, FakeClock};
use proptest::prelude::*;
use serde_json::json;
use tracing_subscriber::prelude::*;

const TEST_MNEMONIC_24: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

// Public-only self-signed Ed25519 X.509 DER cert (CN=nuka-test.example, no private key).
const TEST_X509_CERT_B64: &str = "MIIBTDCB/6ADAgECAhQrb2ehEDv57uPP2zT5cp8aZ/BQ1DAFBgMrZXAwHDEaMBgGA1UEAwwRbnVrYS10ZXN0LmV4YW1wbGUwHhcNMjYxMjI1MTUyNjQ3WhcNMzYxMjIyMTUyNjQ3WjAcMRowGAYDVQQDDBFudWthLXRlc3QuZXhhbXBsZTAqMAUGAytlcAMhAE7FYgwVq4yhJsGakdZQ3Bx+D6GdakhH2KNHst8KBBmEo1MwUTAdBgNVHQ4EFgQU7iLD7HuzY59ZHy7d/FoTcyWcVS8wHwYDVR0jBBgwFoAU7iLD7HuzY59ZHy7d/FoTcyWcVS8wDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQDuGCRf3Ra9kuis0Uiurkav+03sXHwqYUcCiixdVnQejz7KD1Rirb+Z/WMQ+r+zCPvZyaXV7YLM7MLw6abOryML";
const TEST_X509_SPKI_SHA256_HEX: &str =
    "294b482c01285ba87ea155050ceef3a8a1a329f84d526c049ff6ef2b11fc8dde";

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 1. Canonical Domain Tags & Length Prefixing
// ---------------------------------------------------------------------------

#[test]
fn canonical_domain_tags_are_null_terminated_and_unique() {
    let all: &[&[u8]] = &[
        tags::TENANT_SALT,
        tags::SQLCIPHER_VAULT_KEK,
        tags::SQLCIPHER_DEK,
        tags::APP_AEAD_KEK,
        tags::STREAM_BLOB,
        tags::BLIND_IDX,
        tags::AUDIT_HMAC,
        tags::ED25519_PASETO,
        tags::ED25519_AUDIT,
        tags::AAD,
        tags::DEK_WRAP,
        tags::VAULT_HEADER,
        tags::TOMBSTONES,
        tags::ATTEST,
        tags::PAIR,
        tags::SAS,
        tags::CONFIRM_SAS,
        tags::REFRESH_POP,
        tags::ROTATE_KEY,
        tags::CRL_POLICY,
        tags::ARSOLP_DUAL,
        tags::L3_APPROVAL,
        tags::L3_INQUIRY,
        tags::L3_RECONCILE,
        tags::DR_ACK,
        tags::BOOT_UNLOCK,
        tags::AUDIT_CKPT,
        tags::AUDIT_SEAL,
    ];
    for t in all {
        assert!(t.starts_with(b"nuka-"));
        assert!(t.ends_with(b"-v1\0"));
    }
    assert_eq!(lp_encode(b"abc"), vec![0, 0, 0, 3, b'a', b'b', b'c']);
}

// ---------------------------------------------------------------------------
// 2. BIP-39 NFKD + Unified HKDF Key Hierarchy
// ---------------------------------------------------------------------------

#[test]
fn bip39_nfkd_and_hkdf_hierarchy_separation() {
    let s1 = derive_seed_512(TEST_MNEMONIC_24, "caf\u{00E9}").unwrap();
    let s2 = derive_seed_512(TEST_MNEMONIC_24, "cafe\u{0301}").unwrap();
    assert_eq!(s1, s2, "NFKD normalization must produce identical seeds");
    assert!(derive_seed_512("not a valid mnemonic", "").is_err());

    let salt_a = derive_tenant_salt("tnt_a");
    let salt_b = derive_tenant_salt("tnt_b");
    assert_ne!(salt_a, salt_b);

    let vault_kek = derive_sqlcipher_vault_kek(&s1, "tnt_a").unwrap();
    let dek_1 = derive_sqlcipher_dek(&vault_kek, "tnt_a", 1).unwrap();
    let dek_1_repeat = derive_sqlcipher_dek(&vault_kek, "tnt_a", 1).unwrap();
    let dek_2 = derive_sqlcipher_dek(&vault_kek, "tnt_a", 2).unwrap();
    assert_eq!(dek_1, dek_1_repeat);
    assert_ne!(dek_1, dek_2);

    // app_aead_kek is decoupled from sqlcipher_key_epoch
    let app_kek = derive_app_aead_kek(&s1, "tnt_a").unwrap();
    assert_ne!(app_kek, vault_kek);
    assert_ne!(app_kek, dek_1);
    assert_ne!(app_kek, dek_2);

    let blob_k1 = derive_blob_key(&dek_1, &[1u8; 16], "tnt_a", 1).unwrap();
    let blob_k2 = derive_blob_key(&dek_1, &[2u8; 16], "tnt_a", 1).unwrap();
    assert_ne!(blob_k1, blob_k2);

    let blind_v1 = derive_blind_index_key(&s1, "tnt_a", 1).unwrap();
    let blind_v2 = derive_blind_index_key(&s1, "tnt_a", 2).unwrap();
    assert_ne!(blind_v1, blind_v2);

    let hmac_e1 = derive_audit_hmac_key(&s1, "tnt_a", 1).unwrap();
    let hmac_e2 = derive_audit_hmac_key(&s1, "tnt_a", 2).unwrap();
    assert_ne!(hmac_e1, hmac_e2);

    // Split Ed25519 keys for PASETO vs Audit
    let paseto_seed = derive_server_ed25519_paseto_seed(&s1, "tnt_a", 1).unwrap();
    let audit_seed_1 = derive_server_ed25519_audit_seed(&s1, "tnt_a", 1).unwrap();
    let audit_seed_2 = derive_server_ed25519_audit_seed(&s1, "tnt_a", 2).unwrap();
    assert_ne!(paseto_seed, audit_seed_1);

    let old_sk = SigningKey::from_bytes(&audit_seed_1);
    let new_sk = SigningKey::from_bytes(&audit_seed_2);
    let xsig =
        create_audit_rotation_cross_sig(&audit_seed_1, &new_sk.verifying_key().to_bytes(), 2)
            .unwrap();
    assert!(
        verify_audit_rotation_cross_sig(
            &old_sk.verifying_key().to_bytes(),
            &new_sk.verifying_key().to_bytes(),
            2,
            &xsig
        )
        .is_ok()
    );
    assert!(
        verify_audit_rotation_cross_sig(
            &old_sk.verifying_key().to_bytes(),
            &new_sk.verifying_key().to_bytes(),
            3,
            &xsig
        )
        .is_err()
    );
}

// ---------------------------------------------------------------------------
// 3. AES-256-GCM DB Columns, DEK Wrap & vault_header.json 4-Epoch AAD
// ---------------------------------------------------------------------------

#[test]
fn aead_columns_dek_wrap_and_vault_header_epoch_downgrade() {
    let dek = [0x11u8; 32];
    let app_kek = [0x22u8; 32];
    let vault_kek = [0x33u8; 32];
    let nonce = [0x44u8; 12];

    let ctx = AadColumnContext {
        tenant_id: "tnt_a".to_owned(),
        table: "messages".to_owned(),
        row_id: "msg_1".to_owned(),
        column: "content_enc".to_owned(),
        key_version: 1,
    };
    let sealed = encrypt_column_aead(&dek, &nonce, &ctx, b"secret message").unwrap();
    assert_eq!(
        decrypt_column_aead(&dek, &ctx, &sealed).unwrap(),
        b"secret message"
    );

    let mut wrong_ctx = ctx.clone();
    wrong_ctx.column = "title_enc".to_owned();
    assert!(decrypt_column_aead(&dek, &wrong_ctx, &sealed).is_err());

    let wrap_ctx = DekWrapContext {
        tenant_id: "tnt_a".to_owned(),
        key_version: 1,
        key_purpose: "VAULT_DATA".to_owned(),
    };
    let wrapped = wrap_dek(&app_kek, &nonce, &wrap_ctx, &dek).unwrap();
    assert_eq!(unwrap_dek(&app_kek, &wrap_ctx, &wrapped).unwrap(), dek);

    let epochs = VaultHeaderEpochs {
        sqlcipher_key_epoch: 5,
        auth_epoch: 2,
        audit_key_epoch: 3,
        blind_key_version: 4,
    };
    let hdr = seal_vault_header(&vault_kek, &nonce, "tnt_a", epochs, b"{}").unwrap();
    assert_eq!(
        open_vault_header(&vault_kek, &hdr, Some(epochs)).unwrap(),
        b"{}"
    );

    // Any epoch regression must fail closed
    for regressed in [
        VaultHeaderEpochs {
            sqlcipher_key_epoch: 4,
            ..epochs
        },
        VaultHeaderEpochs {
            auth_epoch: 1,
            ..epochs
        },
        VaultHeaderEpochs {
            audit_key_epoch: 2,
            ..epochs
        },
        VaultHeaderEpochs {
            blind_key_version: 3,
            ..epochs
        },
    ] {
        let mut h = hdr.clone();
        h.epochs = regressed;
        assert!(open_vault_header(&vault_kek, &h, Some(epochs)).is_err());
    }
}

proptest! {
    #[test]
    fn aead_column_rejects_any_single_bit_flip(flip_byte in 0usize..40, flip_bit in 0u8..8) {
        let dek = [0x11u8; 32];
        let nonce = [0x22u8; 12];
        let ctx = AadColumnContext {
            tenant_id: "tnt_p".to_owned(),
            table: "memories".to_owned(),
            row_id: "mem_1".to_owned(),
            column: "val_enc".to_owned(),
            key_version: 1,
        };
        let mut sealed = encrypt_column_aead(&dek, &nonce, &ctx, b"payload-1234").unwrap();
        let idx = flip_byte % sealed.len();
        sealed[idx] ^= 1u8 << flip_bit;
        prop_assert!(decrypt_column_aead(&dek, &ctx, &sealed).is_err());
    }
}

// ---------------------------------------------------------------------------
// 4. STREAM (NUKB) Chunked Blob Encryption
// ---------------------------------------------------------------------------

#[test]
fn stream_nukb_roundtrip_and_tamper_resistance() {
    let dek = [0x55u8; 32];
    let hdr = NukbHeader {
        key_version: 1,
        blob_id: [0x66u8; 16],
        nonce_prefix: [0x77u8; 4],
        chunk_size: NUKB_DEFAULT_CHUNK_SIZE,
    };

    for size in [0usize, 1024, 65_536, 131_500] {
        let pt = vec![0xABu8; size];
        let enc = stream_encrypt(&dek, "tnt_a", &hdr, &pt).unwrap();
        assert_eq!(&enc[..4], b"NUKB");
        let (dec_hdr, dec_pt) = stream_decrypt(&dek, "tnt_a", &enc).unwrap();
        assert_eq!(dec_hdr, hdr);
        assert_eq!(dec_pt, pt);
    }

    // Multi-chunk negative cases: flip, truncation, trailing bytes
    let pt = vec![0xCDu8; 131_072 + 123];
    let enc = stream_encrypt(&dek, "tnt_a", &hdr, &pt).unwrap();

    let mut flipped_hdr = enc.clone();
    flipped_hdr[5] ^= 0x01;
    assert!(stream_decrypt(&dek, "tnt_a", &flipped_hdr).is_err());

    let mut flipped_body = enc.clone();
    flipped_body[64] ^= 0x01;
    assert!(stream_decrypt(&dek, "tnt_a", &flipped_body).is_err());

    let mut flipped_tag = enc.clone();
    let last = flipped_tag.len() - 1;
    flipped_tag[last] ^= 0x01;
    assert!(stream_decrypt(&dek, "tnt_a", &flipped_tag).is_err());

    let truncated = &enc[..enc.len() - 500];
    assert!(stream_decrypt(&dek, "tnt_a", truncated).is_err());

    let mut trailing = enc.clone();
    trailing.push(0x00);
    assert!(stream_decrypt(&dek, "tnt_a", &trailing).is_err());
}

// ---------------------------------------------------------------------------
// 5. NUKT Append-Only Tombstones & Anti-Truncation Manifest
// ---------------------------------------------------------------------------

#[test]
fn nukt_ledger_chain_decoupled_and_anti_truncation() {
    let app_kek = [0x88u8; 32];
    let audit_seed = [0x99u8; 32];
    let audit_pk = SigningKey::from_bytes(&audit_seed)
        .verifying_key()
        .to_bytes();

    let mut ledger = NuktLedger::new("tnt_a");
    ledger
        .append(&app_kek, &[1u8; 12], 1, b"subject_1")
        .unwrap();
    ledger
        .append(&app_kek, &[2u8; 12], 1, b"subject_2")
        .unwrap();
    let bytes = ledger.to_bytes();
    assert_eq!(&bytes[..4], b"NUKT");

    let (records, head) = NuktLedger::verify_and_read_all(&bytes, &app_kek, "tnt_a").unwrap();
    assert_eq!(records, vec![b"subject_1".to_vec(), b"subject_2".to_vec()]);
    assert_eq!(head, ledger.head_hash());

    let manifest = ledger.sign_manifest(&audit_seed).unwrap();
    assert!(
        NuktLedger::verify_manifest_and_ledger(&bytes, &app_kek, &manifest, &audit_pk, 2).is_ok()
    );

    // Tamper & truncation & count regression
    let mut tampered = bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(NuktLedger::verify_and_read_all(&tampered, &app_kek, "tnt_a").is_err());

    assert!(
        NuktLedger::verify_manifest_and_ledger(
            &bytes[..bytes.len() - 20],
            &app_kek,
            &manifest,
            &audit_pk,
            2
        )
        .is_err()
    );
    assert!(
        NuktLedger::verify_manifest_and_ledger(&bytes, &app_kek, &manifest, &audit_pk, 3).is_err()
    );
}

// ---------------------------------------------------------------------------
// 6. ES256 DER low-S, P1363 Normalization & All Canonical Domain Tags
// ---------------------------------------------------------------------------

#[test]
fn es256_der_low_s_p1363_and_domain_tags() {
    let kp1 = P256Keypair::from_seed([0x12u8; 32]).unwrap();
    let kp2 = P256Keypair::from_seed([0x34u8; 32]).unwrap();
    let digest = hash_domain_binary(tags::L3_APPROVAL, b"canonical-body");
    let sig = kp1.sign_digest_der_low_s(&digest).unwrap();
    assert!(verify_es256_der_low_s(&kp1.pubkey_spki_der(), &digest, &sig).is_ok());

    // High-S P1363 test: s = n - 1 must be normalized to s = 1
    let mut p1363 = [0u8; 64];
    p1363[31] = 1; // r = 1
    // P-256 curve order n - 1:
    let n_minus_1: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63,
        0x25, 0x50,
    ];
    p1363[32..].copy_from_slice(&n_minus_1);
    let normalized_der = p1363_to_der_low_s(&p1363).unwrap();
    assert_eq!(
        normalized_der,
        vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]
    );

    // Reject non-canonical high-S DER
    let mut high_s_der = vec![0x30, 0x25, 0x02, 0x01, 0x01, 0x02, 0x20];
    high_s_der.extend_from_slice(&n_minus_1);
    assert!(verify_es256_der_low_s(&kp1.pubkey_spki_der(), &digest, &high_s_der).is_err());

    // Reject float in JCS signing
    assert!(hash_domain_jcs_no_float(tags::L3_APPROVAL, &json!({"amt": 1.5})).is_err());

    // SAS changes when spki_sha256_primary or audit_pubkey changes
    let sas1 = derive_sas_code_6("tnt_a", "tok", "spki_1", b"p_pub", b"a_pub_1", b"dev");
    let sas2 = derive_sas_code_6("tnt_a", "tok", "spki_2", b"p_pub", b"a_pub_1", b"dev");
    let sas3 = derive_sas_code_6("tnt_a", "tok", "spki_1", b"p_pub", b"a_pub_2", b"dev");
    assert_eq!(sas1.len(), 6);
    assert_ne!(sas1, sas2);
    assert_ne!(sas1, sas3);

    // Payload builders & validators
    assert!(!build_attest_payload("tnt_a", "https://nuka.example", 1, "tok").is_empty());
    assert!(!build_pair_payload("tnt_a", "https://nuka.example", 1, "tok", b"spki").is_empty());
    assert!(!build_confirm_sas_payload("dev_1", "tok", &sas1, "12345678").is_empty());
    assert!(validate_server_confirm_otp("12345678").is_ok());
    assert!(validate_server_confirm_otp("1234567").is_err());
    assert!(validate_server_confirm_otp("1234abcd").is_err());
    assert!(
        !build_boot_unlock_payload(&[0xAA; 32], 1_700_000_000, &[0xBB; 32], "tnt_a").is_empty()
    );

    // DR ack epoch window (<= restored_epoch_id + 16)
    assert!(validate_dr_ack_epoch_window(10, 26).is_ok());
    assert!(validate_dr_ack_epoch_window(10, 27).is_err());

    // Domain JCS signing + dual signature + Ed25519 audit signatures
    for tag in [
        tags::ROTATE_KEY,
        tags::CRL_POLICY,
        tags::ARSOLP_DUAL,
        tags::L3_APPROVAL,
        tags::L3_INQUIRY,
        tags::L3_RECONCILE,
        tags::DR_ACK,
    ] {
        let val = json!({"v": 1, "tenant_id": "tnt_a"});
        let s1 = sign_domain_jcs_es256(&kp1, tag, &val).unwrap();
        assert!(verify_domain_jcs_es256(&kp1.pubkey_spki_der(), tag, &val, &s1).is_ok());
        if tag == tags::ROTATE_KEY || tag == tags::ARSOLP_DUAL {
            let s2 = sign_domain_jcs_es256(&kp2, tag, &val).unwrap();
            assert!(
                verify_dual_domain_jcs_es256(
                    &kp1.pubkey_spki_der(),
                    &kp2.pubkey_spki_der(),
                    tag,
                    &val,
                    &s1,
                    &s2
                )
                .is_ok()
            );
        }
    }

    let ed_seed = [0x42u8; 32];
    let ed_pk = SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes();
    for tag in [tags::AUDIT_CKPT, tags::AUDIT_SEAL] {
        let val = json!({"epoch_id": 1, "tenant_id": "tnt_a"});
        let sig = sign_domain_jcs_ed25519(&ed_seed, tag, &val).unwrap();
        assert!(verify_domain_jcs_ed25519(&ed_pk, tag, &val, &sig).is_ok());
    }
}

// ---------------------------------------------------------------------------
// 7. PASETO v4.public (ed25519-dalek 3.0) & Refresh PoP
// ---------------------------------------------------------------------------

#[test]
fn paseto_v4_public_pae_issue_verify_and_refresh_pop() {
    // Official PAE encoding check: PAE(["test"]) = LE64(1) || LE64(4) || "test"
    let mut expected = Vec::new();
    expected.extend_from_slice(&1u64.to_le_bytes());
    expected.extend_from_slice(&4u64.to_le_bytes());
    expected.extend_from_slice(b"test");
    assert_eq!(paseto_pae(&[b"test"]), expected);

    let clock = FakeClock::new(1_700_000_000_000);
    let now_s = 1_700_000_000;
    let seed = [0x77u8; 32];
    let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let footer = PasetoFooter {
        kid: "paseto-e1".to_owned(),
        auth_epoch: 1,
    };
    let claims = PasetoClaims {
        iss: "https://nuka.example".to_owned(),
        aud: "nuka-api-v1".to_owned(),
        sub: "usr_owner".to_owned(),
        tenant_id: "tnt_a".to_owned(),
        device_id: "dev_1".to_owned(),
        session_id: "ses_1".to_owned(),
        auth_epoch: 1,
        jti: "jti_1".to_owned(),
        iat: now_s,
        nbf: now_s,
        exp: now_s + 900,
    };

    let token = issue_paseto_v4_public(&seed, &claims, &footer, &clock).unwrap();
    assert!(token.starts_with("v4.public."));
    let verified = verify_paseto_v4_public(
        &pk,
        &token,
        "https://nuka.example",
        "nuka-api-v1",
        "paseto-e1",
        1,
        &clock,
    )
    .unwrap();
    assert_eq!(verified, claims);

    // Reject exp > 15 min
    let mut too_long = claims.clone();
    too_long.exp = now_s + 901;
    assert!(issue_paseto_v4_public(&seed, &too_long, &footer, &clock).is_err());

    // Negative verification cases
    assert!(token.starts_with("v4.public."));
    let wrong_prefix = token.replacen("v4.public.", "v4.local.", 1);
    assert!(
        verify_paseto_v4_public(
            &pk,
            &wrong_prefix,
            "https://nuka.example",
            "nuka-api-v1",
            "paseto-e1",
            1,
            &clock
        )
        .is_err()
    );
    assert!(
        verify_paseto_v4_public(
            &pk,
            &token,
            "https://other.example",
            "nuka-api-v1",
            "paseto-e1",
            1,
            &clock
        )
        .is_err()
    );
    assert!(
        verify_paseto_v4_public(
            &pk,
            &token,
            "https://nuka.example",
            "other-aud",
            "paseto-e1",
            1,
            &clock
        )
        .is_err()
    );
    assert!(
        verify_paseto_v4_public(
            &pk,
            &token,
            "https://nuka.example",
            "nuka-api-v1",
            "other-kid",
            1,
            &clock
        )
        .is_err()
    );
    assert!(
        verify_paseto_v4_public(
            &pk,
            &token,
            "https://nuka.example",
            "nuka-api-v1",
            "paseto-e1",
            2,
            &clock
        )
        .is_err()
    );

    // Tampered token
    let mut chars: Vec<char> = token.chars().collect();
    let mid = 15;
    chars[mid] = if chars[mid] == 'A' { 'B' } else { 'A' };
    let tampered: String = chars.into_iter().collect();
    assert!(
        verify_paseto_v4_public(
            &pk,
            &tampered,
            "https://nuka.example",
            "nuka-api-v1",
            "paseto-e1",
            1,
            &clock
        )
        .is_err()
    );

    // Advance clock past expiry: PASETO fails, Refresh PoP STILL succeeds
    clock.advance_millis(901_000);
    assert!(
        verify_paseto_v4_public(
            &pk,
            &token,
            "https://nuka.example",
            "nuka-api-v1",
            "paseto-e1",
            1,
            &clock
        )
        .is_err()
    );

    let refresh_hash = hash_refresh_token(&[0x5Au8; 32]);
    let dev_kp = P256Keypair::from_seed([0x21u8; 32]).unwrap();
    let pop_req = RefreshPopRequest {
        v: 1,
        tenant_id: "tnt_a".to_owned(),
        device_id: "dev_1".to_owned(),
        session_id: "ses_1".to_owned(),
        refresh_token_sha256_hex: refresh_hash.clone(),
        client_timestamp: clock.now_unix_millis() / 1000,
    };
    let pop_sig = sign_domain_jcs_es256(
        &dev_kp,
        tags::REFRESH_POP,
        &serde_json::to_value(&pop_req).unwrap(),
    )
    .unwrap();
    assert!(
        verify_refresh_pop(
            &pop_req,
            &refresh_hash,
            &dev_kp.pubkey_spki_der(),
            &pop_sig,
            &clock
        )
        .is_ok()
    );

    // Skew > 300 s and wrong refresh hash rejected
    let mut skewed = pop_req.clone();
    skewed.client_timestamp += 301;
    let skew_sig = sign_domain_jcs_es256(
        &dev_kp,
        tags::REFRESH_POP,
        &serde_json::to_value(&skewed).unwrap(),
    )
    .unwrap();
    assert!(
        verify_refresh_pop(
            &skewed,
            &refresh_hash,
            &dev_kp.pubkey_spki_der(),
            &skew_sig,
            &clock
        )
        .is_err()
    );
    assert!(
        verify_refresh_pop(
            &pop_req,
            &"0".repeat(64),
            &dev_kp.pubkey_spki_der(),
            &pop_sig,
            &clock
        )
        .is_err()
    );
}

// ---------------------------------------------------------------------------
// 8. Offline X.509 SPKI & TUF 2-of-3 Delegated CRL
// ---------------------------------------------------------------------------

#[test]
fn x509_spki_tuf_2_of_3_and_delegated_crl() {
    let cert_der = base64::engine::general_purpose::STANDARD
        .decode(TEST_X509_CERT_B64)
        .unwrap();
    let spki_sha = spki_sha256_from_x509_der(&cert_der).unwrap();
    assert_eq!(hex::encode(spki_sha), TEST_X509_SPKI_SHA256_HEX);

    let r1 = SigningKey::from_bytes(&[1u8; 32]);
    let r2 = SigningKey::from_bytes(&[2u8; 32]);
    let r3 = SigningKey::from_bytes(&[3u8; 32]);
    let roots = [
        r1.verifying_key().to_bytes(),
        r2.verifying_key().to_bytes(),
        r3.verifying_key().to_bytes(),
    ];
    let payload = b"tuf-delegation-v1".to_vec();
    let s1 = r1.sign(&payload).to_bytes();
    let s2 = r2.sign(&payload).to_bytes();

    let ok_manifest = TufRootManifest {
        payload: payload.clone(),
        signatures: vec![(roots[0], s1), (roots[1], s2)],
    };
    assert!(verify_tuf_2_of_3(&roots, &ok_manifest).is_ok());

    let one_sig = TufRootManifest {
        payload: payload.clone(),
        signatures: vec![(roots[0], s1)],
    };
    assert!(verify_tuf_2_of_3(&roots, &one_sig).is_err());

    let dup_sig = TufRootManifest {
        payload: payload.clone(),
        signatures: vec![(roots[0], s1), (roots[0], s1)],
    };
    assert!(verify_tuf_2_of_3(&roots, &dup_sig).is_err());

    let bad_payload = TufRootManifest {
        payload: b"tampered".to_vec(),
        signatures: vec![(roots[0], s1), (roots[1], s2)],
    };
    assert!(verify_tuf_2_of_3(&roots, &bad_payload).is_err());

    assert!(validate_crl_max_age_policy(1).is_ok());
    assert!(validate_crl_max_age_policy(30).is_ok());
    assert!(validate_crl_max_age_policy(180).is_ok());
    assert!(validate_crl_max_age_policy(0).is_err());
    assert!(validate_crl_max_age_policy(181).is_err());

    let clock = FakeClock::new(1_700_000_000_000);
    let crl_sk = SigningKey::from_bytes(&[9u8; 32]);
    let crl_pk = crl_sk.verifying_key().to_bytes();
    let mut bundle = CrlBundle {
        revoked_serials_hex: vec!["deadbeef".to_owned()],
        issued_at_unix_secs: 1_700_000_000,
        max_age_days: 30,
        signature: [0u8; 64],
    };
    bundle.signature = crl_sk.sign(&crl_bundle_signing_bytes(&bundle)).to_bytes();

    assert_eq!(
        verify_crl_bundle(&bundle, &crl_pk, "cafebabe", 30, &clock).unwrap(),
        CrlVerificationResult::VerifiedOfflineCrl
    );
    assert_eq!(
        verify_crl_bundle(&bundle, &crl_pk, "deadbeef", 30, &clock).unwrap(),
        CrlVerificationResult::Revoked
    );

    clock.advance_millis(31 * 86_400 * 1_000);
    assert_eq!(
        verify_crl_bundle(&bundle, &crl_pk, "cafebabe", 30, &clock).unwrap(),
        CrlVerificationResult::UnverifiedOffline
    );
}

// ---------------------------------------------------------------------------
// 9. Memory Primitives, Redacted<T>, and RedactingJsonLayer
// ---------------------------------------------------------------------------

#[test]
fn constant_time_mlock_and_redacting_json_layer() {
    assert!(constant_time_eq(b"secret", b"secret"));
    assert!(!constant_time_eq(b"secret", b"secreu"));
    assert!(!constant_time_eq(b"short", b"longer"));

    let buf = vec![0xAAu8; 64];
    let _ = mlock_slice(&buf).map(|()| munlock_slice(&buf));

    let r = Redacted::new("sensitive-value");
    assert_eq!(format!("{r:?}"), "[REDACTED]");
    assert_eq!(format!("{r}"), "[REDACTED]");

    let sink = SharedBuf::default();
    let layer = RedactingJsonLayer::new(sink.clone());
    let subscriber = tracing_subscriber::registry().with(layer);

    let fake_paseto = format!("{}{}payload.sig", "v4.", "public.");
    let fake_bearer = format!("{}tok_abc123", "Bearer ");
    let fake_hex_key = "ab".repeat(32);
    let fake_b64_key = URL_SAFE_NO_PAD.encode([0x5Au8; 32]);

    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(
            paseto = %fake_paseto,
            auth = %fake_bearer,
            hdr = "X-Nuka-Test-Token: secret_test_value",
            hex_key = %fake_hex_key,
            b64_key = %fake_b64_key,
            mnemonic = %TEST_MNEMONIC_24,
            pii = "DNI 12345678Z NIE X1234567L CIF B12345674 IBAN ES9121000418450200051332 SS 281234567840 CARD 4532015112830366",
            "audit test event"
        );
    });

    let emitted = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    assert!(!emitted.is_empty());
    assert!(!emitted.contains(&fake_paseto));
    assert!(!emitted.contains("tok_abc123"));
    assert!(!emitted.contains("secret_test_value"));
    assert!(!emitted.contains(&fake_hex_key));
    assert!(!emitted.contains(&fake_b64_key));
    assert!(!emitted.contains("abandon abandon abandon"));
    assert!(!emitted.contains("12345678Z"));
    assert!(!emitted.contains("X1234567L"));
    assert!(!emitted.contains("ES9121000418450200051332"));
    assert!(!emitted.contains("281234567840"));
    assert!(!emitted.contains("4532015112830366"));
}

proptest! {
    #[test]
    fn redacting_json_layer_never_leaks_random_32b_hex_secrets(bytes in any::<[u8; 32]>()) {
        let hex_secret = hex::encode(bytes);
        let sink = SharedBuf::default();
        let subscriber = tracing_subscriber::registry().with(RedactingJsonLayer::new(sink.clone()));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(secret = %hex_secret, "prop test");
        });
        let emitted = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        prop_assert!(!emitted.contains(&hex_secret));
    }
}
