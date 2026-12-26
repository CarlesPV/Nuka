//! Gate 1 (TDD Red) Step 5 Suite for `nuka-server`:
//! - `seed::load_seed_512` (0600 JSON, 0600 2-line, stdin fallback, Unix 0644 rejection)
//! - `cli::Cli` parsing and `admin::execute_admin` across all 9 subcommands
//! - `http::build_audit_router` (`GET /api/v1/audit/epochs`, `POST /api/v1/audit/dr-challenge`,
//!   `POST /api/v1/audit/dr-ack`) via `tower::ServiceExt::oneshot` (0 network calls).

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use clap::Parser;
use ed25519_dalek::{Signer, SigningKey};
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use nuka_adapters_sqlcipher::admin_ops::init_vault_tenant;
use nuka_adapters_sqlcipher::audit::append_typed_audit_event;
use nuka_adapters_sqlcipher::nukt_store::NuktFileStore;
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool,
};
use nuka_domain::revocation::RevocationCache;
use nuka_domain::{DeviceId, SessionId, TenantId, UserId};
use nuka_infra_common::crypto::kdf::{
    derive_app_aead_kek, derive_seed_512, derive_server_ed25519_audit_seed,
    derive_server_ed25519_paseto_seed,
};
use nuka_infra_common::crypto::paseto::{PasetoClaims, PasetoFooter, issue_paseto_v4_public};
use nuka_infra_common::crypto::signing::{P256Keypair, sign_domain_jcs_es256};
use nuka_infra_common::crypto::tags;
use nuka_infra_common::crypto::x509_crl::{CrlBundle, crl_bundle_signing_bytes};
use nuka_ports::{Clock, FakeClock};
use nuka_server::ServerError;
use nuka_server::admin::{CommandOutput, CommandRunner, OsCommandRunner, execute_admin};
use nuka_server::cli::{AdminCommand, BackupAction, Cli, Command};
use nuka_server::http::{AuditHttpState, build_audit_router};
use nuka_server::seed::load_seed_512;
use rusqlite::params;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

const TEST_MNEMONIC_24: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const BASE_UNIX_MILLIS: i64 = 1_798_200_000_000;
const TENANT: &str = "tnt_srv5";
const OWNER_USER: &str = "usr_owner";
const MEMBER_USER: &str = "usr_member";
const OWNER_HW_DEV: &str = "dev_owner_hw";
const OWNER_SW_DEV: &str = "dev_owner_sw";
const MEMBER_HW_DEV: &str = "dev_member_hw";
const SESSION_OK: &str = "ses_ok";
const PASETO_ISS: &str = "nuka-server";
const PASETO_AUD: &str = "nuka-client";
const PASETO_KID: &str = "paseto-e1";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("nuka_step5_{prefix}_{}_{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    #[allow(dead_code)]
    fn path(&self) -> &Path {
        &self.path
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
    std::fs::write(path, bytes).expect("write file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .expect("set file mode");
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
}

fn test_seed_a() -> [u8; 64] {
    derive_seed_512(TEST_MNEMONIC_24, "").expect("seed A")
}

#[allow(dead_code)]
fn test_seed_b() -> [u8; 64] {
    derive_seed_512(TEST_MNEMONIC_24, "nuka-step5-rot-b").expect("seed B")
}

fn ts_rfc3339(clock: &dyn Clock) -> String {
    nuka_adapters_sqlcipher::pragmas::format_rfc3339_utc(clock).expect("rfc3339")
}

#[derive(Default)]
struct FakeRunner {
    calls: Mutex<Vec<(String, Vec<String>)>>,
}

impl FakeRunner {
    fn captured(&self) -> Vec<(String, Vec<String>)> {
        self.calls.lock().unwrap().clone()
    }
}

impl CommandRunner for FakeRunner {
    fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, ServerError> {
        self.calls
            .lock()
            .unwrap()
            .push((program.to_owned(), args.to_vec()));
        Ok(CommandOutput {
            status_code: 0,
            stdout: r#"{"snapshot_id":"snap_test_01"}"#.to_owned(),
            stderr: String::new(),
        })
    }
}

fn parse_admin(args: &[&str]) -> nuka_server::cli::AdminCommand {
    let cli = Cli::try_parse_from(args).expect("CLI args must parse");
    match cli.command {
        Some(Command::Admin { action }) => action,
        other => panic!("expected admin subcommand, got {other:?}"),
    }
}

fn issue_token(
    seed_512: &[u8; 64],
    tenant_id: &str,
    user_id: &str,
    device_id: &str,
    session_id: &str,
    auth_epoch: u32,
    clock: &dyn Clock,
) -> String {
    let paseto_seed = derive_server_ed25519_paseto_seed(seed_512, tenant_id, auth_epoch).unwrap();
    let now_s = clock.now_unix_millis().div_euclid(1000);
    let claims = PasetoClaims {
        iss: PASETO_ISS.to_owned(),
        aud: PASETO_AUD.to_owned(),
        sub: user_id.to_owned(),
        tenant_id: tenant_id.to_owned(),
        device_id: device_id.to_owned(),
        session_id: session_id.to_owned(),
        auth_epoch,
        jti: format!("jti_{user_id}_{device_id}_{now_s}"),
        iat: now_s,
        nbf: now_s,
        exp: now_s + 600,
    };
    let footer = PasetoFooter {
        kid: PASETO_KID.to_owned(),
        auth_epoch,
    };
    issue_paseto_v4_public(&paseto_seed, &claims, &footer, clock).expect("issue paseto")
}

/// Converts a canonical ASN.1 DER low-S P-256 signature into a high-S DER signature (`n - s`).
fn negate_der_s_to_high_s(low_der: &[u8]) -> Vec<u8> {
    // Parse SEQUENCE { INTEGER r, INTEGER s }.
    assert_eq!(low_der[0], 0x30);
    let mut i = 2;
    assert_eq!(low_der[i], 0x02);
    let r_len = low_der[i + 1] as usize;
    let r_bytes = &low_der[i + 2..i + 2 + r_len];
    i += 2 + r_len;
    assert_eq!(low_der[i], 0x02);
    let s_len = low_der[i + 1] as usize;
    let s_raw = &low_der[i + 2..i + 2 + s_len];
    let mut s = [0u8; 32];
    let s_trim = s_raw.strip_prefix(&[0x00]).unwrap_or(s_raw);
    s[32 - s_trim.len()..].copy_from_slice(s_trim);

    // P-256 curve order n.
    let n: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63,
        0x25, 0x51,
    ];
    let mut s_high = [0u8; 32];
    let mut borrow = 0i16;
    for idx in (0..32).rev() {
        let diff = (n[idx] as i16) - (s[idx] as i16) - borrow;
        if diff < 0 {
            s_high[idx] = (diff + 256) as u8;
            borrow = 1;
        } else {
            s_high[idx] = diff as u8;
            borrow = 0;
        }
    }

    let enc_int = |v: &[u8]| -> Vec<u8> {
        let mut start = 0;
        while start + 1 < v.len() && v[start] == 0 {
            start += 1;
        }
        let slice = &v[start..];
        let mut out = vec![0x02];
        if slice[0] & 0x80 != 0 {
            out.push((slice.len() + 1) as u8);
            out.push(0x00);
        } else {
            out.push(slice.len() as u8);
        }
        out.extend_from_slice(slice);
        out
    };
    let r_der = enc_int(r_bytes.strip_prefix(&[0x00]).unwrap_or(r_bytes));
    let s_der = enc_int(&s_high);
    let mut seq = vec![0x30, (r_der.len() + s_der.len()) as u8];
    seq.extend_from_slice(&r_der);
    seq.extend_from_slice(&s_der);
    seq
}

fn assert_hardened_headers(headers: &http::HeaderMap) {
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert!(headers.get("strict-transport-security").is_some());
    assert!(headers.get("x-trace-id").is_some());
    assert!(headers.get("set-cookie").is_none());
    assert!(headers.get("access-control-allow-origin").is_none());
}

async fn read_json_body(resp: http::Response<axum::body::Body>) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("valid JSON response body")
}

struct HttpFixture {
    _dir: TestTempDir,
    clock: Arc<FakeClock>,
    seed: [u8; 64],
    rev_cache: Arc<RevocationCache>,
    owner_hw_kp: P256Keypair,
    owner_sw_kp: P256Keypair,
    member_hw_kp: P256Keypair,
    router: axum::Router,
}

fn setup_http_fixture() -> HttpFixture {
    let dir = TestTempDir::new("http_audit");
    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let now = ts_rfc3339(clock.as_ref());
    let seed = test_seed_a();
    let cfg = DualStorageConfig {
        vault_path: dir.join("nuka_vault.db"),
        header_path: dir.join("vault_header.json"),
        ephemeral_path: dir.join("nuka_ephemeral.db"),
        tenant_id: TENANT.to_owned(),
        high_priority_capacity: DEFAULT_HIGH_PRIORITY_CAPACITY,
        low_priority_capacity: DEFAULT_LOW_PRIORITY_CAPACITY,
    };
    let pool = Arc::new(DualStoragePool::open_or_init(cfg, &seed, clock.clone()).unwrap());
    init_vault_tenant(
        &pool,
        &seed,
        TENANT,
        OWNER_USER,
        "owner@test.invalid",
        "Owner",
        "HTTP Test Tenant",
        clock.as_ref(),
    )
    .unwrap();
    append_typed_audit_event(
        &pool,
        TENANT,
        "TEST_SEED_EVENT",
        Some("L1"),
        r#"{"ok":true}"#,
        &seed,
        clock.as_ref(),
    )
    .unwrap();

    let owner_hw_kp = P256Keypair::from_seed([0x11u8; 32]).unwrap();
    let owner_sw_kp = P256Keypair::from_seed([0x22u8; 32]).unwrap();
    let member_hw_kp = P256Keypair::from_seed([0x33u8; 32]).unwrap();

    let owner_hw_spki = owner_hw_kp.pubkey_spki_der();
    let owner_sw_spki = owner_sw_kp.pubkey_spki_der();
    let member_hw_spki = member_hw_kp.pubkey_spki_der();
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO users(id, tenant_id, username_hmac, display_name_enc, role, active, created_at)
             VALUES (?1, ?2, 'hmac_member', X'01', 'MEMBER', 1, ?3);",
            params![MEMBER_USER, TENANT, now],
        )?;
        conn.execute(
            "INSERT INTO devices(id, tenant_id, user_id, device_name_enc, platform, pairing_state, signing_alg, device_pubkey_spki, hardware_attestation_tier, crl_verification_status, host_spki_confirmed, created_at)
             VALUES
             (?1, ?4, ?5, X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?6, 'STRONGBOX', 'VERIFIED_OFFLINE_CRL', 1, ?9),
             (?2, ?4, ?5, X'01', 'linux',   'ACTIVE', 'ES256_DER_LOW_S', ?7, 'SOFTWARE_AUDIT', 'UNVERIFIED_OFFLINE', 1, ?9),
             (?3, ?4, ?8, X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?10, 'TEE', 'VERIFIED_OFFLINE_CRL', 1, ?9);",
            params![
                OWNER_HW_DEV,
                OWNER_SW_DEV,
                MEMBER_HW_DEV,
                TENANT,
                OWNER_USER,
                owner_hw_spki,
                owner_sw_spki,
                MEMBER_USER,
                now,
                member_hw_spki,
            ],
        )?;
        Ok(())
    })
    .unwrap();

    let rev_cache = Arc::new(RevocationCache::new());
    rev_cache.set_tenant_auth_epoch(&TenantId::new(TENANT).unwrap(), 1);
    let state = Arc::new(AuditHttpState::new(
        pool,
        rev_cache.clone(),
        clock.clone(),
        TENANT.to_owned(),
        seed,
    ));
    let router = build_audit_router(state);
    HttpFixture {
        _dir: dir,
        clock,
        seed,
        rev_cache,
        owner_hw_kp,
        owner_sw_kp,
        member_hw_kp,
        router,
    }
}

#[test]
fn load_seed_512_supports_0600_json_two_line_stdin_and_rejects_0644() {
    let dir = TestTempDir::new("seed_loader");
    let expected = test_seed_a();

    // 1. Valid 0600 JSON file.
    let json_path = dir.join("seed.json");
    let json_body = serde_json::json!({
        "mnemonic": TEST_MNEMONIC_24,
        "passphrase": ""
    });
    write_mode(&json_path, json_body.to_string().as_bytes(), 0o600);
    let mut empty = Cursor::new(Vec::<u8>::new());
    let loaded_json = load_seed_512(Some(&json_path), &mut empty).expect("load 0600 JSON seed");
    assert_eq!(&*loaded_json, &expected);

    // 2. Valid 0600 2-line file.
    let txt_path = dir.join("seed.txt");
    let two_line = format!("{TEST_MNEMONIC_24}\n\n");
    write_mode(&txt_path, two_line.as_bytes(), 0o600);
    let loaded_txt = load_seed_512(Some(&txt_path), &mut empty).expect("load 0600 2-line seed");
    assert_eq!(&*loaded_txt, &expected);

    // 3. Stdin fallback when seed_file is None.
    let mut stdin_reader = Cursor::new(two_line.into_bytes());
    let loaded_stdin = load_seed_512(None, &mut stdin_reader).expect("load seed from stdin");
    assert_eq!(&*loaded_stdin, &expected);

    // 4. Reject loose 0644 permissions on Unix.
    #[cfg(unix)]
    {
        let loose_path = dir.join("seed_loose.json");
        write_mode(&loose_path, json_body.to_string().as_bytes(), 0o644);
        assert!(
            load_seed_512(Some(&loose_path), &mut empty).is_err(),
            "0644 seed file must be rejected on Unix"
        );
    }
}

#[test]
fn admin_cli_executes_all_nine_subcommands() {
    let dir = TestTempDir::new("admin_all_9");
    let data_dir = dir.join("data");
    let staging_dir = dir.join("staging");
    let sockets_dir = dir.join("sockets");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&staging_dir).unwrap();
    std::fs::create_dir_all(&sockets_dir).unwrap();

    let seed_a_path = dir.join("seed_a.json");
    let seed_b_path = dir.join("seed_b.json");
    let seed_a = test_seed_a();
    let app_kek = derive_app_aead_kek(&seed_a, TENANT).unwrap();
    let audit_seed = derive_server_ed25519_audit_seed(&seed_a, TENANT, 1).unwrap();
    write_mode(
        &seed_a_path,
        serde_json::json!({ "mnemonic": TEST_MNEMONIC_24, "passphrase": "" })
            .to_string()
            .as_bytes(),
        0o600,
    );
    write_mode(
        &seed_b_path,
        serde_json::json!({ "mnemonic": TEST_MNEMONIC_24, "passphrase": "nuka-step5-rot-b" })
            .to_string()
            .as_bytes(),
        0o600,
    );

    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let runner = FakeRunner::default();
    let mut empty = Cursor::new(Vec::<u8>::new());

    // 1a. init-vault with 0600 --seed-file.
    let cmd_init = parse_admin(&[
        "nuka-server",
        "admin",
        "init-vault",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--seed-file",
        seed_a_path.to_str().unwrap(),
    ]);
    let init_out = execute_admin(cmd_init, clock.clone(), &mut empty, &runner)
        .expect("init-vault via seed-file");
    assert_eq!(init_out["tenant_id"], TENANT);

    // 1b. init-vault with stdin fallback on a second directory.
    let data_dir_stdin = dir.join("data_stdin");
    std::fs::create_dir_all(&data_dir_stdin).unwrap();
    let cmd_init_stdin = parse_admin(&[
        "nuka-server",
        "admin",
        "init-vault",
        "--data-dir",
        data_dir_stdin.to_str().unwrap(),
        "--tenant-id",
        TENANT,
    ]);
    let mut stdin_seed = Cursor::new(format!("{TEST_MNEMONIC_24}\n\n").into_bytes());
    execute_admin(cmd_init_stdin, clock.clone(), &mut stdin_seed, &runner)
        .expect("init-vault via stdin");

    // Seed a device so revoke-device and import-crl have targets.
    let kp = P256Keypair::from_seed([0x55u8; 32]).unwrap();
    let rev_serial = hex::encode(Sha256::digest(kp.pubkey_spki_der()));
    let cfg = DualStorageConfig {
        vault_path: data_dir.join("nuka_vault.db"),
        header_path: data_dir.join("vault_header.json"),
        ephemeral_path: data_dir.join("nuka_ephemeral.db"),
        tenant_id: TENANT.to_owned(),
        high_priority_capacity: DEFAULT_HIGH_PRIORITY_CAPACITY,
        low_priority_capacity: DEFAULT_LOW_PRIORITY_CAPACITY,
    };
    let pool = DualStoragePool::open_or_init(cfg, &seed_a, clock.clone()).unwrap();
    let dev_spki = kp.pubkey_spki_der();
    let now = ts_rfc3339(clock.as_ref());
    let app_kek_for_dev = app_kek;
    pool.write_high_priority_sync(move |conn| {
        let wrapped_dek: Vec<u8> = conn.query_row(
            "SELECT wrapped_dek_enc FROM tenant_keys
             WHERE tenant_id = ?1 AND key_purpose = 'AEAD_DEK' AND key_version = 1;",
            params![TENANT],
            |r| r.get(0),
        )?;
        let aead_dek = nuka_infra_common::crypto::aead::unwrap_dek(
            &app_kek_for_dev,
            &nuka_infra_common::crypto::aead::DekWrapContext {
                tenant_id: TENANT.to_owned(),
                key_version: 1,
                key_purpose: "AEAD_DEK".to_owned(),
            },
            &wrapped_dek,
        )?;
        let dev_name_enc = nuka_infra_common::crypto::aead::encrypt_column_aead(
            &aead_dek,
            &[0x42u8; 12],
            &nuka_infra_common::crypto::aead::AadColumnContext {
                tenant_id: TENANT.to_owned(),
                table: "devices".to_owned(),
                row_id: "dev_cli".to_owned(),
                column: "device_name_enc".to_owned(),
                key_version: 1,
            },
            b"CLI Test Device",
        )?;
        conn.execute(
            "INSERT INTO devices(id, tenant_id, user_id, device_name_enc, platform, pairing_state, signing_alg, device_pubkey_spki, hardware_attestation_tier, crl_verification_status, host_spki_confirmed, created_at)
             VALUES ('dev_cli', ?1, 'usr_owner', ?2, 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?3, 'STRONGBOX', 'UNVERIFIED_OFFLINE', 1, ?4);",
            params![TENANT, dev_name_enc, dev_spki, now],
        )?;
        Ok(())
    })
    .unwrap();
    drop(pool);

    // 2. revoke-device rejects missing --bip39-recovery and succeeds with it.
    let cmd_rev_no_flag = parse_admin(&[
        "nuka-server",
        "admin",
        "revoke-device",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--device-id",
        "dev_cli",
        "--seed-file",
        seed_a_path.to_str().unwrap(),
    ]);
    assert!(
        execute_admin(cmd_rev_no_flag, clock.clone(), &mut empty, &runner).is_err(),
        "revoke-device without --bip39-recovery must fail"
    );

    let cmd_rev_ok = parse_admin(&[
        "nuka-server",
        "admin",
        "revoke-device",
        "--bip39-recovery",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--device-id",
        "dev_cli",
        "--seed-file",
        seed_a_path.to_str().unwrap(),
    ]);
    let rev_out = execute_admin(cmd_rev_ok, clock.clone(), &mut empty, &runner)
        .expect("revoke-device with --bip39-recovery");
    assert_eq!(rev_out["device_id"], "dev_cli");

    // 3. import-crl <bundle>.
    let crl_sk = SigningKey::from_bytes(&[0x66u8; 32]);
    let crl_pk_hex = hex::encode(crl_sk.verifying_key().to_bytes());
    let mut bundle = CrlBundle {
        revoked_serials_hex: vec![rev_serial],
        issued_at_unix_secs: clock.now_unix_millis().div_euclid(1000),
        max_age_days: 30,
        signature: [0u8; 64],
    };
    bundle.signature = crl_sk.sign(&crl_bundle_signing_bytes(&bundle)).to_bytes();
    let bundle_path = dir.join("android_crl_bundle.json");
    let bundle_json = serde_json::json!({
        "revoked_serials_hex": bundle.revoked_serials_hex,
        "issued_at_unix_secs": bundle.issued_at_unix_secs,
        "max_age_days": bundle.max_age_days,
        "signature_hex": hex::encode(bundle.signature),
    });
    write_mode(&bundle_path, bundle_json.to_string().as_bytes(), 0o600);
    let cmd_crl = parse_admin(&[
        "nuka-server",
        "admin",
        "import-crl",
        bundle_path.to_str().unwrap(),
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--crl-pubkey-hex",
        &crl_pk_hex,
        "--seed-file",
        seed_a_path.to_str().unwrap(),
    ]);
    let crl_out = execute_admin(cmd_crl, clock.clone(), &mut empty, &runner).expect("import-crl");
    assert_eq!(crl_out["devices_revoked"], 1);

    // 4a. backup now (staging-dir mode).
    let cmd_bk_stage = parse_admin(&[
        "nuka-server",
        "admin",
        "backup",
        "now",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--staging-dir",
        staging_dir.to_str().unwrap(),
        "--seed-file",
        seed_a_path.to_str().unwrap(),
    ]);
    execute_admin(cmd_bk_stage, clock.clone(), &mut empty, &runner).expect("backup now staging");

    // 4b. backup now with loose 0644 restic password file must fail on Unix.
    #[cfg(unix)]
    {
        let loose_pw = dir.join("restic_loose.pw");
        write_mode(&loose_pw, b"test-pw-vector\n", 0o644);
        let cmd_bk_bad_pw = parse_admin(&[
            "nuka-server",
            "admin",
            "backup",
            "now",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--tenant-id",
            TENANT,
            "--staging-dir",
            staging_dir.to_str().unwrap(),
            "--restic-repo",
            "/tmp/fake-restic-repo",
            "--restic-password-file",
            loose_pw.to_str().unwrap(),
            "--seed-file",
            seed_a_path.to_str().unwrap(),
        ]);
        assert!(
            execute_admin(cmd_bk_bad_pw, clock.clone(), &mut empty, &runner).is_err(),
            "0644 restic password file must be rejected"
        );
    }

    // 4c. backup now with 0600 restic password file asserts ephemeral excludes.
    let good_pw = dir.join("restic.pw");
    write_mode(&good_pw, b"test-pw-vector\n", 0o600);
    let cmd_bk_restic = parse_admin(&[
        "nuka-server",
        "admin",
        "backup",
        "now",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--staging-dir",
        staging_dir.to_str().unwrap(),
        "--restic-repo",
        "/tmp/fake-restic-repo",
        "--restic-password-file",
        good_pw.to_str().unwrap(),
        "--seed-file",
        seed_a_path.to_str().unwrap(),
    ]);
    execute_admin(cmd_bk_restic, clock.clone(), &mut empty, &runner).expect("backup now restic");
    let calls = runner.captured();
    assert!(
        !calls.is_empty(),
        "expected restic CommandRunner invocation"
    );
    let joined = calls[0].1.join(" ");
    assert!(joined.contains("--exclude") && joined.contains("nuka_ephemeral.db*"));
    assert!(joined.contains("nuka_ephemeral.db.key"));

    // 4d. backup status.
    let cmd_bk_status = parse_admin(&[
        "nuka-server",
        "admin",
        "backup",
        "status",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--staging-dir",
        staging_dir.to_str().unwrap(),
    ]);
    execute_admin(cmd_bk_status, clock.clone(), &mut empty, &runner).expect("backup status");

    // 5. restore-dr --max-epoch 128 after deleting vault_header.json.
    let nukt = NuktFileStore::create_or_open(
        data_dir.join("tombstones_ledger.enc"),
        data_dir.join("tombstones_manifest.json"),
        TENANT,
        app_kek,
        audit_seed,
        1,
        0,
    )
    .unwrap();
    nukt.append_record(1, br#"{"subject_hmac":"dr_cli_sub"}"#)
        .unwrap();
    drop(nukt);
    std::fs::remove_file(data_dir.join("vault_header.json")).unwrap();
    let cmd_restore = parse_admin(&[
        "nuka-server",
        "admin",
        "restore-dr",
        "--max-epoch",
        "128",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--seed-file",
        seed_a_path.to_str().unwrap(),
    ]);
    let dr_out =
        execute_admin(cmd_restore, clock.clone(), &mut empty, &runner).expect("restore-dr");
    assert_eq!(dr_out["tombstones_replayed"], 1);
    assert!(data_dir.join("vault_header.json").exists());

    // 6. audit-verify passes on clean chain, fails on tampered DB.
    let cmd_av_ok = parse_admin(&[
        "nuka-server",
        "admin",
        "audit-verify",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--seed-file",
        seed_a_path.to_str().unwrap(),
    ]);
    execute_admin(cmd_av_ok, clock.clone(), &mut empty, &runner).expect("audit-verify clean");

    let data_dir_tamper = dir.join("data_tamper");
    std::fs::create_dir_all(&data_dir_tamper).unwrap();
    let cmd_init_t = parse_admin(&[
        "nuka-server",
        "admin",
        "init-vault",
        "--data-dir",
        data_dir_tamper.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--seed-file",
        seed_a_path.to_str().unwrap(),
    ]);
    execute_admin(cmd_init_t, clock.clone(), &mut empty, &runner).expect("init tamper dir");
    {
        let vault_kek =
            nuka_infra_common::crypto::kdf::derive_sqlcipher_vault_kek(&seed_a, TENANT).unwrap();
        let sql_dek =
            nuka_infra_common::crypto::kdf::derive_sqlcipher_dek(&vault_kek, TENANT, 1).unwrap();
        let raw = rusqlite::Connection::open(data_dir_tamper.join("nuka_vault.db")).unwrap();
        nuka_adapters_sqlcipher::pragmas::apply_after_connect_pragmas(
            &raw,
            &sql_dek,
            nuka_adapters_sqlcipher::pragmas::ConnectionRole::VaultWriter,
            false,
        )
        .unwrap();
        raw.execute_batch("DROP TRIGGER trg_security_audit_logs_no_update;")
            .unwrap();
        raw.execute(
            "UPDATE security_audit_logs SET entry_mac = '0000000000000000000000000000000000000000000000000000000000000000' WHERE tenant_id = ?1;",
            params![TENANT],
        )
        .unwrap();
    }
    let cmd_av_bad = parse_admin(&[
        "nuka-server",
        "admin",
        "audit-verify",
        "--data-dir",
        data_dir_tamper.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--seed-file",
        seed_a_path.to_str().unwrap(),
    ]);
    assert!(
        execute_admin(cmd_av_bad, clock.clone(), &mut empty, &runner).is_err(),
        "audit-verify must fail on tampered DB"
    );

    // 7. kill-switch cleans orphan .sock files in --sockets-dir.
    let orphan_sock = sockets_dir.join("orphan_worker.sock");
    std::fs::write(&orphan_sock, b"").unwrap();
    let cmd_ks = parse_admin(&[
        "nuka-server",
        "admin",
        "kill-switch",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--sockets-dir",
        sockets_dir.to_str().unwrap(),
        "--seed-file",
        seed_a_path.to_str().unwrap(),
    ]);
    execute_admin(cmd_ks, clock.clone(), &mut empty, &runner).expect("kill-switch");
    assert!(!orphan_sock.exists(), "orphan .sock file must be removed");

    // 8. reencrypt start + resume.
    let cmd_re_start = parse_admin(&[
        "nuka-server",
        "admin",
        "reencrypt",
        "start",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--old-seed-file",
        seed_a_path.to_str().unwrap(),
        "--new-seed-file",
        seed_b_path.to_str().unwrap(),
    ]);
    execute_admin(cmd_re_start, clock.clone(), &mut empty, &runner).expect("reencrypt start");

    let cmd_re_resume = parse_admin(&[
        "nuka-server",
        "admin",
        "reencrypt",
        "resume",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--old-seed-file",
        seed_a_path.to_str().unwrap(),
        "--new-seed-file",
        seed_b_path.to_str().unwrap(),
    ]);
    let _ = execute_admin(cmd_re_resume, clock.clone(), &mut empty, &runner);

    // 9. export et64 + export sbom-info.
    let cmd_et64 = parse_admin(&["nuka-server", "admin", "export", "et64"]);
    let et64_out =
        execute_admin(cmd_et64, clock.clone(), &mut empty, &runner).expect("export et64");
    assert!(et64_out.is_object());

    let cmd_sbom = parse_admin(&["nuka-server", "admin", "export", "sbom-info"]);
    let sbom_out = execute_admin(cmd_sbom, clock, &mut empty, &runner).expect("export sbom-info");
    assert_eq!(sbom_out["license"], "PolyForm-Noncommercial-1.0.0");
    let excluded = sbom_out["excluded_byo"]
        .as_array()
        .expect("excluded_byo array");
    let ex_str = serde_json::to_string(excluded).unwrap();
    assert!(ex_str.contains("SearXNG") && ex_str.contains("Valkey"));
}

#[tokio::test]
async fn http_audit_epochs_auth_headers_and_pagination() {
    let fx = setup_http_fixture();

    // Missing token -> 401 RFC 9457.
    let req_no_auth = Request::builder()
        .method("GET")
        .uri("/api/v1/audit/epochs")
        .body(axum::body::Body::empty())
        .unwrap();
    let resp_no_auth = fx.router.clone().oneshot(req_no_auth).await.unwrap();
    assert_eq!(resp_no_auth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp_no_auth
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );
    assert_hardened_headers(resp_no_auth.headers());

    // Bad token -> 401.
    let req_bad = Request::builder()
        .method("GET")
        .uri("/api/v1/audit/epochs")
        .header("authorization", "Bearer v4.public.invalid.invalid")
        .body(axum::body::Body::empty())
        .unwrap();
    let resp_bad = fx.router.clone().oneshot(req_bad).await.unwrap();
    assert_eq!(resp_bad.status(), StatusCode::UNAUTHORIZED);
    assert_hardened_headers(resp_bad.headers());

    // Valid token -> 200 with seals + audit_checkpoint + hardened headers.
    let tok = issue_token(
        &fx.seed,
        TENANT,
        OWNER_USER,
        OWNER_HW_DEV,
        SESSION_OK,
        1,
        fx.clock.as_ref(),
    );
    let req_ok = Request::builder()
        .method("GET")
        .uri("/api/v1/audit/epochs?cursor=0&limit=10")
        .header("authorization", format!("Bearer {tok}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let resp_ok = fx.router.clone().oneshot(req_ok).await.unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    assert_hardened_headers(resp_ok.headers());
    let body = read_json_body(resp_ok).await;
    assert_eq!(body["v"], 1);
    assert_eq!(body["seals"].as_array().unwrap().len(), 1);
    assert!(body["audit_checkpoint"]["server_sig_ed25519"].is_string());

    // Expired token -> 401.
    let _ = fx.clock.advance_millis(601_000);
    let req_exp = Request::builder()
        .method("GET")
        .uri("/api/v1/audit/epochs")
        .header("authorization", format!("Bearer {tok}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let resp_exp = fx.router.clone().oneshot(req_exp).await.unwrap();
    assert_eq!(resp_exp.status(), StatusCode::UNAUTHORIZED);

    // Revoked device -> 401/403.
    let fresh_tok = issue_token(
        &fx.seed,
        TENANT,
        OWNER_USER,
        OWNER_HW_DEV,
        SESSION_OK,
        1,
        fx.clock.as_ref(),
    );
    fx.rev_cache
        .revoke_device(&DeviceId::new(OWNER_HW_DEV).unwrap());
    let req_rev = Request::builder()
        .method("GET")
        .uri("/api/v1/audit/epochs")
        .header("authorization", format!("Bearer {fresh_tok}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let resp_rev = fx.router.clone().oneshot(req_rev).await.unwrap();
    assert!(
        resp_rev.status() == StatusCode::UNAUTHORIZED || resp_rev.status() == StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn http_dr_challenge_and_dr_ack_happy_path_and_security_negatives() {
    let fx = setup_http_fixture();
    let owner_tok = issue_token(
        &fx.seed,
        TENANT,
        OWNER_USER,
        OWNER_HW_DEV,
        SESSION_OK,
        1,
        fx.clock.as_ref(),
    );

    // Negative: client_prev_known_epoch > restored_epoch_id + 16 rejected on dr-challenge.
    let req_over = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-challenge")
        .header("authorization", format!("Bearer {owner_tok}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({ "client_prev_known_epoch": 18 }).to_string(),
        ))
        .unwrap();
    let resp_over = fx.router.clone().oneshot(req_over).await.unwrap();
    assert!(
        resp_over.status() == StatusCode::CONFLICT
            || resp_over.status() == StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_hardened_headers(resp_over.headers());

    // Happy path dr-challenge (restored_epoch_id = 1, client_prev_known_epoch = 5 -> new_epoch_id = 6).
    let req_ch = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-challenge")
        .header("authorization", format!("Bearer {owner_tok}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({ "client_prev_known_epoch": 5 }).to_string(),
        ))
        .unwrap();
    let resp_ch = fx.router.clone().oneshot(req_ch).await.unwrap();
    assert_eq!(resp_ch.status(), StatusCode::OK);
    assert_hardened_headers(resp_ch.headers());
    let ch = read_json_body(resp_ch).await;
    let nonce = ch["dr_challenge_nonce"].as_str().unwrap().to_owned();
    let restored_ep = ch["restored_epoch_id"].as_i64().unwrap();
    let new_ep = ch["new_epoch_id"].as_i64().unwrap();
    assert_eq!(restored_ep, 1);
    assert_eq!(new_ep, 6);

    let client_ts = fx.clock.now_unix_millis().div_euclid(1000);
    let sign_payload = json!({
        "v": 1,
        "tenant_id": TENANT,
        "restored_epoch_id": restored_ep,
        "client_prev_known_epoch": 5,
        "new_epoch_id": new_ep,
        "dr_challenge_nonce": nonce,
        "client_timestamp": client_ts,
    });
    let valid_sig = sign_domain_jcs_es256(&fx.owner_hw_kp, tags::DR_ACK, &sign_payload).unwrap();
    let ack_body = json!({
        "v": 1,
        "tenant_id": TENANT,
        "restored_epoch_id": restored_ep,
        "client_prev_known_epoch": 5,
        "new_epoch_id": new_ep,
        "dr_challenge_nonce": nonce,
        "client_timestamp": client_ts,
        "client_signature_es256": STANDARD.encode(&valid_sig),
    });

    // Negative: missing Idempotency-Key -> 400 RFC 9457.
    let req_no_idem = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-ack")
        .header("authorization", format!("Bearer {owner_tok}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(ack_body.to_string()))
        .unwrap();
    let resp_no_idem = fx.router.clone().oneshot(req_no_idem).await.unwrap();
    assert_eq!(resp_no_idem.status(), StatusCode::BAD_REQUEST);
    assert_hardened_headers(resp_no_idem.headers());

    // Negative: high-S ES256 signature rejected -> 403.
    let high_s_sig = negate_der_s_to_high_s(&valid_sig);
    let mut high_s_body = ack_body.clone();
    high_s_body["client_signature_es256"] = json!(STANDARD.encode(&high_s_sig));
    let req_hs = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-ack")
        .header("authorization", format!("Bearer {owner_tok}"))
        .header("idempotency-key", "idem_hs")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(high_s_body.to_string()))
        .unwrap();
    let resp_hs = fx.router.clone().oneshot(req_hs).await.unwrap();
    assert_eq!(resp_hs.status(), StatusCode::FORBIDDEN);

    // Negative: wrong device signature -> 403.
    let wrong_sig = sign_domain_jcs_es256(&fx.member_hw_kp, tags::DR_ACK, &sign_payload).unwrap();
    let mut wrong_body = ack_body.clone();
    wrong_body["client_signature_es256"] = json!(STANDARD.encode(&wrong_sig));
    let req_ws = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-ack")
        .header("authorization", format!("Bearer {owner_tok}"))
        .header("idempotency-key", "idem_ws")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(wrong_body.to_string()))
        .unwrap();
    let resp_ws = fx.router.clone().oneshot(req_ws).await.unwrap();
    assert_eq!(resp_ws.status(), StatusCode::FORBIDDEN);

    // Negative: SOFTWARE_AUDIT device rejected -> 403.
    let sw_tok = issue_token(
        &fx.seed,
        TENANT,
        OWNER_USER,
        OWNER_SW_DEV,
        "ses_sw",
        1,
        fx.clock.as_ref(),
    );
    let sw_sig = sign_domain_jcs_es256(&fx.owner_sw_kp, tags::DR_ACK, &sign_payload).unwrap();
    let mut sw_body = ack_body.clone();
    sw_body["client_signature_es256"] = json!(STANDARD.encode(&sw_sig));
    let req_sw = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-ack")
        .header("authorization", format!("Bearer {sw_tok}"))
        .header("idempotency-key", "idem_sw")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(sw_body.to_string()))
        .unwrap();
    let resp_sw = fx.router.clone().oneshot(req_sw).await.unwrap();
    assert_eq!(resp_sw.status(), StatusCode::FORBIDDEN);

    // Negative: MEMBER role rejected -> 403.
    let member_tok = issue_token(
        &fx.seed,
        TENANT,
        MEMBER_USER,
        MEMBER_HW_DEV,
        "ses_mem",
        1,
        fx.clock.as_ref(),
    );
    let req_mem = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-ack")
        .header("authorization", format!("Bearer {member_tok}"))
        .header("idempotency-key", "idem_mem")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(wrong_body.to_string()))
        .unwrap();
    let resp_mem = fx.router.clone().oneshot(req_mem).await.unwrap();
    assert_eq!(resp_mem.status(), StatusCode::FORBIDDEN);

    // Happy path dr-ack -> 200 + updated audit_checkpoint.
    let req_ok = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-ack")
        .header("authorization", format!("Bearer {owner_tok}"))
        .header("idempotency-key", "idem_ok_1")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(ack_body.to_string()))
        .unwrap();
    let resp_ok = fx.router.clone().oneshot(req_ok).await.unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    assert_hardened_headers(resp_ok.headers());
    let ok_json = read_json_body(resp_ok).await;
    assert_eq!(ok_json["audit_checkpoint"]["epoch_id"], 6);

    // Idempotent retry with SAME Idempotency-Key returns cached 200 without creating duplicate seal.
    let req_dup = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-ack")
        .header("authorization", format!("Bearer {owner_tok}"))
        .header("idempotency-key", "idem_ok_1")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(ack_body.to_string()))
        .unwrap();
    let resp_dup = fx.router.clone().oneshot(req_dup).await.unwrap();
    assert_eq!(resp_dup.status(), StatusCode::OK);
    let dup_json = read_json_body(resp_dup).await;
    assert_eq!(dup_json["audit_checkpoint"]["epoch_id"], 6);

    // Nonce replay with DIFFERENT Idempotency-Key -> 401/409.
    let req_replay = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-ack")
        .header("authorization", format!("Bearer {owner_tok}"))
        .header("idempotency-key", "idem_replay_2")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(ack_body.to_string()))
        .unwrap();
    let resp_replay = fx.router.clone().oneshot(req_replay).await.unwrap();
    assert!(
        resp_replay.status() == StatusCode::CONFLICT
            || resp_replay.status() == StatusCode::UNAUTHORIZED
    );

    // Expired nonce (advance FakeClock by 301_000 ms) -> 401/409.
    let req_ch2 = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-challenge")
        .header("authorization", format!("Bearer {owner_tok}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({ "client_prev_known_epoch": 6 }).to_string(),
        ))
        .unwrap();
    let resp_ch2 = fx.router.clone().oneshot(req_ch2).await.unwrap();
    assert_eq!(resp_ch2.status(), StatusCode::OK);
    let ch2 = read_json_body(resp_ch2).await;
    let nonce2 = ch2["dr_challenge_nonce"].as_str().unwrap().to_owned();
    let ts2 = fx.clock.now_unix_millis().div_euclid(1000);
    let p2 = json!({
        "v": 1,
        "tenant_id": TENANT,
        "restored_epoch_id": ch2["restored_epoch_id"],
        "client_prev_known_epoch": 6,
        "new_epoch_id": ch2["new_epoch_id"],
        "dr_challenge_nonce": nonce2,
        "client_timestamp": ts2,
    });
    let sig2 = sign_domain_jcs_es256(&fx.owner_hw_kp, tags::DR_ACK, &p2).unwrap();
    let mut b2 = p2.clone();
    b2["client_signature_es256"] = json!(STANDARD.encode(&sig2));

    let _ = fx.clock.advance_millis(301_000);
    let owner_tok2 = issue_token(
        &fx.seed,
        TENANT,
        OWNER_USER,
        OWNER_HW_DEV,
        SESSION_OK,
        1,
        fx.clock.as_ref(),
    );
    let req_exp_n = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-ack")
        .header("authorization", format!("Bearer {owner_tok2}"))
        .header("idempotency-key", "idem_exp_n")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(b2.to_string()))
        .unwrap();
    let resp_exp_n = fx.router.clone().oneshot(req_exp_n).await.unwrap();
    assert!(
        resp_exp_n.status() == StatusCode::UNAUTHORIZED
            || resp_exp_n.status() == StatusCode::CONFLICT
    );

    // Negative: client_prev_known_epoch > restored_epoch_id + 16 on dr-ack rejected.
    let req_ack_over = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-ack")
        .header("authorization", format!("Bearer {owner_tok2}"))
        .header("idempotency-key", "idem_ack_over")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({
                "v": 1,
                "tenant_id": TENANT,
                "restored_epoch_id": 6,
                "client_prev_known_epoch": 23,
                "new_epoch_id": 24,
                "dr_challenge_nonce": "nonexistent",
                "client_timestamp": fx.clock.now_unix_millis().div_euclid(1000),
                "client_signature_es256": STANDARD.encode(&sig2),
            })
            .to_string(),
        ))
        .unwrap();
    let resp_ack_over = fx.router.clone().oneshot(req_ack_over).await.unwrap();
    assert!(
        resp_ack_over.status() == StatusCode::CONFLICT
            || resp_ack_over.status() == StatusCode::UNPROCESSABLE_ENTITY
    );

    // Negative: deactivated user in RevocationCache rejected.
    let req_ch3 = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-challenge")
        .header("authorization", format!("Bearer {owner_tok2}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({ "client_prev_known_epoch": 6 }).to_string(),
        ))
        .unwrap();
    let resp_ch3 = fx.router.clone().oneshot(req_ch3).await.unwrap();
    assert_eq!(resp_ch3.status(), StatusCode::OK);
    fx.rev_cache
        .deactivate_user(&UserId::new(OWNER_USER).unwrap());
    fx.rev_cache
        .revoke_session(&SessionId::new(SESSION_OK).unwrap());
    let req_deact = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-challenge")
        .header("authorization", format!("Bearer {owner_tok2}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({ "client_prev_known_epoch": 6 }).to_string(),
        ))
        .unwrap();
    let resp_deact = fx.router.clone().oneshot(req_deact).await.unwrap();
    assert!(
        resp_deact.status() == StatusCode::UNAUTHORIZED
            || resp_deact.status() == StatusCode::FORBIDDEN
    );
}

#[test]
fn gate3_sec06_symlink_seed_and_restic_pw_rejected_on_unix() {
    #[cfg(unix)]
    {
        let dir = TestTempDir::new("sec06_symlink");
        let real_seed = dir.join("real_seed.json");
        let link_seed = dir.join("link_seed.json");
        let json_body = json!({
            "mnemonic": TEST_MNEMONIC_24,
            "passphrase": ""
        });
        write_mode(&real_seed, json_body.to_string().as_bytes(), 0o600);
        std::os::unix::fs::symlink(&real_seed, &link_seed).expect("create symlink");
        let mut empty = Cursor::new(Vec::<u8>::new());
        let err = load_seed_512(Some(&link_seed), &mut empty)
            .expect_err("symlink to 0600 seed must be rejected via O_NOFOLLOW");
        assert!(matches!(err, ServerError::PermissionDenied(_)));

        let real_pw = dir.join("real.pw");
        let link_pw = dir.join("link.pw");
        write_mode(&real_pw, b"pw-vector\n", 0o600);
        std::os::unix::fs::symlink(&real_pw, &link_pw).expect("create pw symlink");
        let pw_err = nuka_server::seed::verify_strict_0600(&link_pw)
            .expect_err("symlink to 0600 restic password file must be rejected via O_NOFOLLOW");
        assert!(matches!(pw_err, ServerError::PermissionDenied(_)));
    }
}

#[test]
fn gate3_sec07_sec10_comp01_comp02_comp03_admin_remediations() {
    let dir = TestTempDir::new("admin_gate3");
    let data_dir = dir.join("data");
    let blobs_dir = data_dir.join("blobs");
    let staging_dir = dir.join("staging");
    std::fs::create_dir_all(&blobs_dir).unwrap();
    std::fs::create_dir_all(&staging_dir).unwrap();

    let seed_path = dir.join("seed.json");
    write_mode(
        &seed_path,
        json!({ "mnemonic": TEST_MNEMONIC_24, "passphrase": "" })
            .to_string()
            .as_bytes(),
        0o600,
    );
    let pw_path = dir.join("restic.pw");
    write_mode(&pw_path, b"pw-vector\n", 0o600);

    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let runner = FakeRunner::default();
    let mut empty = Cursor::new(Vec::<u8>::new());

    let cmd_init = parse_admin(&[
        "nuka-server",
        "admin",
        "init-vault",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--seed-file",
        seed_path.to_str().unwrap(),
    ]);
    execute_admin(cmd_init, clock.clone(), &mut empty, &runner).expect("init-vault");

    // SEC-07: reject --restic-repo starting with '-'.
    let cmd_bad_repo = parse_admin(&[
        "nuka-server",
        "admin",
        "backup",
        "now",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--staging-dir",
        staging_dir.to_str().unwrap(),
        "--restic-repo=--option=evil",
        "--restic-password-file",
        pw_path.to_str().unwrap(),
        "--seed-file",
        seed_path.to_str().unwrap(),
    ]);
    let err = execute_admin(cmd_bad_repo, clock.clone(), &mut empty, &runner)
        .expect_err("restic repo starting with '-' must be rejected");
    assert!(matches!(err, ServerError::InvalidInput(_)));
    assert!(runner.captured().is_empty());

    // SEC-10: valid .nukb copied with 0600, symlink skipped; SEC-07: `--repo=` and `--` emitted.
    let good_blob = blobs_dir.join("ok.nukb");
    write_mode(&good_blob, b"NUKB_DATA", 0o644);
    #[cfg(unix)]
    {
        let secret_target = dir.join("secret_target.txt");
        write_mode(&secret_target, b"DO_NOT_COPY", 0o600);
        std::os::unix::fs::symlink(&secret_target, blobs_dir.join("sym.nukb"))
            .expect("create blob symlink");
    }
    let cmd_ok_bk = parse_admin(&[
        "nuka-server",
        "admin",
        "backup",
        "now",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--staging-dir",
        staging_dir.to_str().unwrap(),
        "--restic-repo",
        "/tmp/safe-restic-repo",
        "--restic-password-file",
        pw_path.to_str().unwrap(),
        "--seed-file",
        seed_path.to_str().unwrap(),
    ]);
    let bk_out = execute_admin(cmd_ok_bk, clock.clone(), &mut empty, &runner)
        .expect("backup now with safe args");
    assert_eq!(bk_out["blobs_copied"], 1);
    assert!(staging_dir.join("blobs").join("ok.nukb").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert!(!staging_dir.join("blobs").join("sym.nukb").exists());
        let mode = std::fs::metadata(staging_dir.join("blobs").join("ok.nukb"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let calls = runner.captured();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1[0], "--repo=/tmp/safe-restic-repo");
    assert!(calls[0].1[1].starts_with("--password-file="));
    assert!(calls[0].1.iter().any(|a| a == "--"));

    // COMP-01 & COMP-03: export sbom-info checks.
    let cmd_sbom = parse_admin(&["nuka-server", "admin", "export", "sbom-info"]);
    let sbom_out =
        execute_admin(cmd_sbom, clock.clone(), &mut empty, &runner).expect("export sbom-info");
    let rust_allow = sbom_out["mpl2_rust_allowlist"]
        .as_array()
        .expect("mpl2_rust_allowlist array");
    assert!(rust_allow.iter().any(|v| v == "symphonia-common =0.6.1"));
    assert!(!rust_allow.iter().any(|v| {
        v.as_str()
            .unwrap_or_default()
            .contains("symphonia-utils-xiph")
    }));
    assert_eq!(
        sbom_out["copyright"],
        "Copyright 2026 Carles Peiro (@CarlesPV)"
    );
    let dev_excl = sbom_out["excluded_dev_only"]
        .as_array()
        .expect("excluded_dev_only array");
    let dev_excl_str = serde_json::to_string(dev_excl).unwrap();
    assert!(dev_excl_str.contains("evals/") && dev_excl_str.contains("tools/"));
    assert!(
        sbom_out["mpl2_source_offer"]
            .as_str()
            .unwrap_or_default()
            .contains("NOTICE")
    );

    // COMP-02: export et64 checks + zero banned Unicode chars.
    let cmd_et64 = parse_admin(&["nuka-server", "admin", "export", "et64"]);
    let et64_out = execute_admin(cmd_et64, clock, &mut empty, &runner).expect("export et64");
    assert_eq!(et64_out["eu_ai_act"]["regulation"], "Reg. (UE) 2026/1744");
    assert_eq!(et64_out["eu_ai_act"]["workplace_emotion_inference"], false);
    assert_eq!(et64_out["eu_ai_act"]["annex_iii_4a_4b_excluded"], true);
    assert_eq!(et64_out["eu_ai_act"]["diarization_default_enabled"], false);
    assert_eq!(et64_out["rgpd_art_22_automated_decisions"], false);
    assert_eq!(et64_out["cloud_byo"]["default_enabled"], false);
    assert!(
        !et64_out["summary"]["es"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
    );
    assert!(
        !et64_out["summary"]["en"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
    );
    let et64_serialized = serde_json::to_string(&et64_out).unwrap();
    assert!(
        !et64_serialized.contains('\u{2014}')
            && !et64_serialized.contains('\u{2013}')
            && !et64_serialized.contains('\u{2713}')
    );
}

#[tokio::test]
async fn gate3_sec01_sec03_sec04_dr_ack_hardening() {
    let dir = TestTempDir::new("http_gate3");
    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let now = ts_rfc3339(clock.as_ref());
    let seed = test_seed_a();
    let cfg = DualStorageConfig {
        vault_path: dir.join("nuka_vault.db"),
        header_path: dir.join("vault_header.json"),
        ephemeral_path: dir.join("nuka_ephemeral.db"),
        tenant_id: TENANT.to_owned(),
        high_priority_capacity: DEFAULT_HIGH_PRIORITY_CAPACITY,
        low_priority_capacity: DEFAULT_LOW_PRIORITY_CAPACITY,
    };
    let pool = Arc::new(DualStoragePool::open_or_init(cfg, &seed, clock.clone()).unwrap());
    init_vault_tenant(
        &pool,
        &seed,
        TENANT,
        OWNER_USER,
        "owner@test.invalid",
        "Owner",
        "Gate 3 HTTP Tenant",
        clock.as_ref(),
    )
    .unwrap();
    append_typed_audit_event(
        &pool,
        TENANT,
        "TEST_SEED_EVENT",
        Some("L1"),
        r#"{"ok":true}"#,
        &seed,
        clock.as_ref(),
    )
    .unwrap();

    let owner_hw_kp = P256Keypair::from_seed([0x11u8; 32]).unwrap();
    let unconf_kp = P256Keypair::from_seed([0x41u8; 32]).unwrap();
    let apple_kp = P256Keypair::from_seed([0x42u8; 32]).unwrap();
    let owner_hw_spki = owner_hw_kp.pubkey_spki_der();
    let unconf_spki = unconf_kp.pubkey_spki_der();
    let apple_spki = apple_kp.pubkey_spki_der();

    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO devices(id, tenant_id, user_id, device_name_enc, platform, pairing_state, signing_alg, device_pubkey_spki, hardware_attestation_tier, crl_verification_status, host_spki_confirmed, created_at)
             VALUES
             (?1, ?4, ?5, X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?6, 'STRONGBOX',        'VERIFIED_OFFLINE_CRL', 1, ?9),
             (?2, ?4, ?5, X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?7, 'STRONGBOX',        'VERIFIED_OFFLINE_CRL', 0, ?9),
             (?3, ?4, ?5, X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?8, 'APPLE_APP_ATTEST', 'VERIFIED_OFFLINE_CRL', 1, ?9);",
            params![
                OWNER_HW_DEV,
                "dev_unconfirmed",
                "dev_apple",
                TENANT,
                OWNER_USER,
                owner_hw_spki,
                unconf_spki,
                apple_spki,
                now,
            ],
        )?;
        Ok(())
    })
    .unwrap();

    let rev_cache = Arc::new(RevocationCache::new());
    rev_cache.set_tenant_auth_epoch(&TenantId::new(TENANT).unwrap(), 1);
    let state = Arc::new(AuditHttpState::with_limits(
        pool,
        rev_cache,
        clock.clone(),
        TENANT.to_owned(),
        seed,
        1,
        1,
    ));
    let router = build_audit_router(state);

    let owner_tok = issue_token(
        &seed,
        TENANT,
        OWNER_USER,
        OWNER_HW_DEV,
        SESSION_OK,
        1,
        clock.as_ref(),
    );
    let unconf_tok = issue_token(
        &seed,
        TENANT,
        OWNER_USER,
        "dev_unconfirmed",
        "ses_unconf",
        1,
        clock.as_ref(),
    );
    let apple_tok = issue_token(
        &seed,
        TENANT,
        OWNER_USER,
        "dev_apple",
        "ses_apple",
        1,
        clock.as_ref(),
    );

    // Issue 1st challenge (fills cap=1).
    let req_ch1 = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-challenge")
        .header("authorization", format!("Bearer {owner_tok}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({ "client_prev_known_epoch": 1 }).to_string(),
        ))
        .unwrap();
    let resp_ch1 = router.clone().oneshot(req_ch1).await.unwrap();
    assert_eq!(resp_ch1.status(), StatusCode::OK);
    let ch1 = read_json_body(resp_ch1).await;
    let nonce1 = ch1["dr_challenge_nonce"].as_str().unwrap().to_owned();

    // SEC-04: 2nd challenge hits cap=1 -> 429 Too Many Requests with hardened headers.
    let req_ch_cap = Request::builder()
        .method("POST")
        .uri("/api/v1/audit/dr-challenge")
        .header("authorization", format!("Bearer {owner_tok}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({ "client_prev_known_epoch": 1 }).to_string(),
        ))
        .unwrap();
    let resp_ch_cap = router.clone().oneshot(req_ch_cap).await.unwrap();
    assert_eq!(resp_ch_cap.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        resp_ch_cap
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );
    assert_hardened_headers(resp_ch_cap.headers());

    let ts = clock.now_unix_millis().div_euclid(1000);
    let payload = json!({
        "v": 1,
        "tenant_id": TENANT,
        "restored_epoch_id": 1,
        "client_prev_known_epoch": 1,
        "new_epoch_id": 2,
        "dr_challenge_nonce": nonce1,
        "client_timestamp": ts,
    });
    let ok_sig = sign_domain_jcs_es256(&owner_hw_kp, tags::DR_ACK, &payload).unwrap();
    let mut ack_body = payload.clone();
    ack_body["client_signature_es256"] = json!(STANDARD.encode(&ok_sig));

    // SEC-01: host_spki_confirmed = 0 rejected 403.
    let unconf_sig = sign_domain_jcs_es256(&unconf_kp, tags::DR_ACK, &payload).unwrap();
    let mut unconf_body = payload.clone();
    unconf_body["client_signature_es256"] = json!(STANDARD.encode(&unconf_sig));
    let resp_unconf = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-ack")
                .header("authorization", format!("Bearer {unconf_tok}"))
                .header("idempotency-key", "idem_unconf")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(unconf_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_unconf.status(), StatusCode::FORBIDDEN);

    // SEC-01: reserved tier APPLE_APP_ATTEST rejected 403.
    let apple_sig = sign_domain_jcs_es256(&apple_kp, tags::DR_ACK, &payload).unwrap();
    let mut apple_body = payload.clone();
    apple_body["client_signature_es256"] = json!(STANDARD.encode(&apple_sig));
    let resp_apple = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-ack")
                .header("authorization", format!("Bearer {apple_tok}"))
                .header("idempotency-key", "idem_apple")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(apple_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_apple.status(), StatusCode::FORBIDDEN);

    // Happy path commit fills idempotency cap=1.
    let resp_ok = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-ack")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", "idem_ok_1")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(ack_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);

    // SEC-03: exact same payload + same Idempotency-Key returns cached 200 OK.
    let resp_retry = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-ack")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", "idem_ok_1")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(ack_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_retry.status(), StatusCode::OK);

    // SEC-03: reusing idem_ok_1 with modified JSON payload -> 409 Conflict (RFC 9457).
    let mut modified_body = ack_body.clone();
    modified_body["client_timestamp"] = json!(ts + 1);
    let resp_conflict = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-ack")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", "idem_ok_1")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(modified_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_conflict.status(), StatusCode::CONFLICT);
    assert_eq!(
        resp_conflict
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );
    assert_hardened_headers(resp_conflict.headers());

    // SEC-03: unauthorized device cannot probe or retrieve cached idem_ok_1 response (403).
    let resp_unauth_probe = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-ack")
                .header("authorization", format!("Bearer {unconf_tok}"))
                .header("idempotency-key", "idem_ok_1")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(ack_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_unauth_probe.status(), StatusCode::FORBIDDEN);

    // SEC-04: new Idempotency-Key when idempotency cache is at cap=1 -> 429 Too Many Requests.
    let resp_idem_cap = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-ack")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", "idem_overflow_2")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(ack_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_idem_cap.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_hardened_headers(resp_idem_cap.headers());
}

#[cfg(feature = "sku-b2b-f40")]
#[tokio::test]
async fn gate3_sec02_b2b_f40_requires_verified_offline_crl() {
    let dir = TestTempDir::new("http_sec02_b2b");
    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let now = ts_rfc3339(clock.as_ref());
    let seed = test_seed_a();
    let cfg = DualStorageConfig {
        vault_path: dir.join("nuka_vault.db"),
        header_path: dir.join("vault_header.json"),
        ephemeral_path: dir.join("nuka_ephemeral.db"),
        tenant_id: TENANT.to_owned(),
        high_priority_capacity: DEFAULT_HIGH_PRIORITY_CAPACITY,
        low_priority_capacity: DEFAULT_LOW_PRIORITY_CAPACITY,
    };
    let pool = Arc::new(DualStoragePool::open_or_init(cfg, &seed, clock.clone()).unwrap());
    init_vault_tenant(
        &pool,
        &seed,
        TENANT,
        OWNER_USER,
        "owner@test.invalid",
        "Owner",
        "B2B CRL Test Tenant",
        clock.as_ref(),
    )
    .unwrap();
    append_typed_audit_event(
        &pool,
        TENANT,
        "TEST_SEED_EVENT",
        Some("L1"),
        r#"{"ok":true}"#,
        &seed,
        clock.as_ref(),
    )
    .unwrap();

    let verified_kp = P256Keypair::from_seed([0x71u8; 32]).unwrap();
    let unverified_kp = P256Keypair::from_seed([0x72u8; 32]).unwrap();
    let verified_spki = verified_kp.pubkey_spki_der();
    let unverified_spki = unverified_kp.pubkey_spki_der();
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO devices(id, tenant_id, user_id, device_name_enc, platform, pairing_state, signing_alg, device_pubkey_spki, hardware_attestation_tier, crl_verification_status, host_spki_confirmed, created_at)
             VALUES
             ('dev_b2b_ok',  ?1, ?2, X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?3, 'STRONGBOX', 'VERIFIED_OFFLINE_CRL', 1, ?5),
             ('dev_b2b_unv', ?1, ?2, X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?4, 'STRONGBOX', 'UNVERIFIED_OFFLINE',   1, ?5);",
            params![TENANT, OWNER_USER, verified_spki, unverified_spki, now],
        )?;
        Ok(())
    })
    .unwrap();

    let rev_cache = Arc::new(RevocationCache::new());
    rev_cache.set_tenant_auth_epoch(&TenantId::new(TENANT).unwrap(), 1);
    let state = Arc::new(AuditHttpState::new(
        pool,
        rev_cache,
        clock.clone(),
        TENANT.to_owned(),
        seed,
    ));
    let router = build_audit_router(state);

    let ok_tok = issue_token(
        &seed,
        TENANT,
        OWNER_USER,
        "dev_b2b_ok",
        "ses_b2b_ok",
        1,
        clock.as_ref(),
    );
    let unv_tok = issue_token(
        &seed,
        TENANT,
        OWNER_USER,
        "dev_b2b_unv",
        "ses_b2b_unv",
        1,
        clock.as_ref(),
    );

    let resp_ch = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-challenge")
                .header("authorization", format!("Bearer {ok_tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "client_prev_known_epoch": 1 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ch.status(), StatusCode::OK);
    let ch = read_json_body(resp_ch).await;
    let nonce = ch["dr_challenge_nonce"].as_str().unwrap().to_owned();
    let ts = clock.now_unix_millis().div_euclid(1000);
    let payload = json!({
        "v": 1,
        "tenant_id": TENANT,
        "restored_epoch_id": 1,
        "client_prev_known_epoch": 1,
        "new_epoch_id": 2,
        "dr_challenge_nonce": nonce,
        "client_timestamp": ts,
    });

    // UNVERIFIED_OFFLINE hardware OWNER device MUST be rejected 403 on sku-b2b-f40.
    let unv_sig = sign_domain_jcs_es256(&unverified_kp, tags::DR_ACK, &payload).unwrap();
    let mut unv_body = payload.clone();
    unv_body["client_signature_es256"] = json!(STANDARD.encode(&unv_sig));
    let resp_unv = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-ack")
                .header("authorization", format!("Bearer {unv_tok}"))
                .header("idempotency-key", "idem_b2b_unv")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(unv_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_unv.status(), StatusCode::FORBIDDEN);

    // VERIFIED_OFFLINE_CRL hardware OWNER device MUST succeed 200 on sku-b2b-f40.
    let ok_sig = sign_domain_jcs_es256(&verified_kp, tags::DR_ACK, &payload).unwrap();
    let mut ok_body = payload;
    ok_body["client_signature_es256"] = json!(STANDARD.encode(&ok_sig));
    let resp_ok = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-ack")
                .header("authorization", format!("Bearer {ok_tok}"))
                .header("idempotency-key", "idem_b2b_ok")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(ok_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
}

struct FailingRunner {
    status_code: i32,
    stdout: String,
}

impl CommandRunner for FailingRunner {
    fn run(&self, _program: &str, _args: &[String]) -> Result<CommandOutput, ServerError> {
        Ok(CommandOutput {
            status_code: self.status_code,
            stdout: self.stdout.clone(),
            stderr: "simulated failure".to_owned(),
        })
    }
}

#[test]
fn seed_loader_negative_edge_cases() {
    let dir = TestTempDir::new("seed_neg");
    let mut empty = Cursor::new(Vec::<u8>::new());

    // 1. Missing --seed-file path -> Io error.
    let missing_path = dir.join("does_not_exist.json");
    let err = load_seed_512(Some(&missing_path), &mut empty).expect_err("missing seed file");
    assert!(matches!(err, ServerError::Io(_)));

    // 2. Directory passed as --seed-file -> PermissionDenied.
    let err = load_seed_512(Some(dir.path()), &mut empty).expect_err("directory as seed file");
    assert!(matches!(err, ServerError::PermissionDenied(_)));

    // 3. Oversize input (> 4096 bytes) on stdin -> InvalidInput.
    let oversize = vec![b'a'; 4097];
    let mut oversize_reader = Cursor::new(oversize);
    let err = load_seed_512(None, &mut oversize_reader).expect_err("oversize seed input");
    assert!(matches!(err, ServerError::InvalidInput(_)));

    // 4. Invalid UTF-8 bytes on stdin -> InvalidInput.
    let mut bad_utf8 = Cursor::new(vec![0xffu8, 0xfe, 0xfd]);
    let err = load_seed_512(None, &mut bad_utf8).expect_err("invalid UTF-8 seed input");
    assert!(matches!(err, ServerError::InvalidInput(_)));

    // 5. Empty / whitespace-only stdin -> InvalidInput.
    let mut ws = Cursor::new(b"   \n\t\n  ".to_vec());
    let err = load_seed_512(None, &mut ws).expect_err("whitespace-only seed input");
    assert!(matches!(err, ServerError::InvalidInput(_)));

    // 6. Malformed JSON (`{`) on stdin -> InvalidInput.
    let mut bad_json = Cursor::new(b"{".to_vec());
    let err = load_seed_512(None, &mut bad_json).expect_err("malformed JSON seed input");
    assert!(matches!(err, ServerError::InvalidInput(_)));

    // 7. Plaintext with > 2 lines -> InvalidInput.
    let mut three_lines = Cursor::new(b"line1\nline2\nline3\n".to_vec());
    let err = load_seed_512(None, &mut three_lines).expect_err("plaintext > 2 lines");
    assert!(matches!(err, ServerError::InvalidInput(_)));

    // 8. Empty mnemonic JSON (`{"mnemonic": "   "}`) -> InvalidInput.
    let mut empty_mnemonic = Cursor::new(br#"{"mnemonic": "   "}"#.to_vec());
    let err = load_seed_512(None, &mut empty_mnemonic).expect_err("empty mnemonic");
    assert!(matches!(err, ServerError::InvalidInput(_)));

    // 9. Invalid 12-word mnemonic -> InvalidInput.
    let mut invalid_mnemonic = Cursor::new(
        b"alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu\n".to_vec(),
    );
    let err = load_seed_512(None, &mut invalid_mnemonic).expect_err("invalid 12-word mnemonic");
    assert!(matches!(err, ServerError::InvalidInput(_)));
}

#[tokio::test]
async fn http_audit_and_dr_negative_validation_paths() {
    let fx = setup_http_fixture();
    let owner_tok = issue_token(
        &fx.seed,
        TENANT,
        OWNER_USER,
        OWNER_HW_DEV,
        SESSION_OK,
        1,
        fx.clock.as_ref(),
    );

    // Non-Bearer auth header (`Basic abc`) -> 401.
    for bad_auth in ["Basic abc", "Bearer", "Bearer tok extra"] {
        let resp = fx
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/audit/epochs")
                    .header("authorization", bad_auth)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_hardened_headers(resp.headers());
    }

    // Valid PASETO signed for a different tenant_id key -> 401.
    let other_key_tok = issue_token(
        &fx.seed,
        "other_tnt",
        OWNER_USER,
        OWNER_HW_DEV,
        SESSION_OK,
        1,
        fx.clock.as_ref(),
    );
    let resp_other_key = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/audit/epochs")
                .header("authorization", format!("Bearer {other_key_tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_other_key.status(), StatusCode::UNAUTHORIZED);

    // Valid PASETO signed with server tenant key but claiming a different tenant_id -> 403.
    let paseto_seed = derive_server_ed25519_paseto_seed(&fx.seed, TENANT, 1).unwrap();
    let now_s = fx.clock.now_unix_millis().div_euclid(1000);
    let mismatch_tok = issue_paseto_v4_public(
        &paseto_seed,
        &PasetoClaims {
            iss: PASETO_ISS.to_owned(),
            aud: PASETO_AUD.to_owned(),
            sub: OWNER_USER.to_owned(),
            tenant_id: "other_tnt".to_owned(),
            device_id: OWNER_HW_DEV.to_owned(),
            session_id: SESSION_OK.to_owned(),
            auth_epoch: 1,
            jti: "jti_mismatch".to_owned(),
            iat: now_s,
            nbf: now_s,
            exp: now_s + 600,
        },
        &PasetoFooter {
            kid: PASETO_KID.to_owned(),
            auth_epoch: 1,
        },
        fx.clock.as_ref(),
    )
    .unwrap();
    let resp_mismatch = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/audit/epochs")
                .header("authorization", format!("Bearer {mismatch_tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_mismatch.status(), StatusCode::FORBIDDEN);
    assert_hardened_headers(resp_mismatch.headers());

    // Invalid query parameters on GET /api/v1/audit/epochs -> 400 RFC 9457.
    for uri in [
        "/api/v1/audit/epochs?cursor=abc",
        "/api/v1/audit/epochs?cursor=-1",
        "/api/v1/audit/epochs?limit=abc",
        "/api/v1/audit/epochs?limit=0",
        "/api/v1/audit/epochs?malformed",
    ] {
        let resp = fx
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .header("authorization", format!("Bearer {owner_tok}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "uri={uri}");
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json")
        );
        assert_hardened_headers(resp.headers());
    }

    // limit=101 is clamped server-side to MAX_PAGE_LIMIT (100) and returns 200 OK.
    // Also exercise empty query segment and unknown query key handling.
    let resp_clamp = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/audit/epochs?limit=101&extra=ignored&")
                .header("authorization", format!("Bearer {owner_tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_clamp.status(), StatusCode::OK);
    assert_hardened_headers(resp_clamp.headers());

    // dr-challenge: unauthenticated -> 401.
    let resp_ch_unauth = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-challenge")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "client_prev_known_epoch": 1 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ch_unauth.status(), StatusCode::UNAUTHORIZED);

    // dr-challenge: malformed JSON -> 400.
    let resp_ch_bad = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-challenge")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ch_bad.status(), StatusCode::BAD_REQUEST);
    assert_hardened_headers(resp_ch_bad.headers());

    // dr-challenge: negative client_prev_known_epoch -> 422.
    let resp_ch_neg = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-challenge")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "client_prev_known_epoch": -1 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ch_neg.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // dr-challenge: body > 1 MiB -> 413 Payload Too Large.
    let big_body = vec![b' '; 1024 * 1024 + 1];
    let resp_ch_big = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-challenge")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(big_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ch_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // dr-ack: unauthenticated -> 401.
    let resp_ack_unauth = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-ack")
                .header("idempotency-key", "idem_unauth")
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ack_unauth.status(), StatusCode::UNAUTHORIZED);

    // dr-ack: invalid Idempotency-Key values -> 400.
    let too_long = "k".repeat(129);
    for bad_key in [
        http::HeaderValue::from_static(""),
        http::HeaderValue::from_static("   "),
        http::HeaderValue::from_static("bad key"),
        http::HeaderValue::from_bytes(&[0xff]).unwrap(),
        http::HeaderValue::from_str(&too_long).unwrap(),
    ] {
        let resp = fx
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/audit/dr-ack")
                    .header("authorization", format!("Bearer {owner_tok}"))
                    .header("idempotency-key", bad_key)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_hardened_headers(resp.headers());
    }

    // dr-ack: malformed JSON -> 400.
    let resp_ack_bad_json = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-ack")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", "idem_bad_json")
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ack_bad_json.status(), StatusCode::BAD_REQUEST);

    // dr-ack: body > 1 MiB -> 413 Payload Too Large.
    let big_ack_body = vec![b' '; 1024 * 1024 + 1];
    let resp_ack_big = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-ack")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", "idem_big_ack")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(big_ack_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ack_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Helper for dr-ack negative validation requests.
    let post_ack = |tok: &str, idem: &str, body: Value| {
        let router = fx.router.clone();
        let tok = tok.to_owned();
        let idem = idem.to_owned();
        async move {
            router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/audit/dr-ack")
                        .header("authorization", format!("Bearer {tok}"))
                        .header("idempotency-key", idem)
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap()
        }
    };

    // v: 2 -> 422.
    let resp_v2 = post_ack(
        &owner_tok,
        "idem_v2",
        json!({
            "v": 2,
            "tenant_id": TENANT,
            "restored_epoch_id": 1,
            "client_prev_known_epoch": 1,
            "new_epoch_id": 2,
            "dr_challenge_nonce": "n",
            "client_timestamp": now_s,
            "client_signature_es256": "AA==",
        }),
    )
    .await;
    assert_eq!(resp_v2.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // wrong tenant_id -> 403.
    let resp_wt = post_ack(
        &owner_tok,
        "idem_wt",
        json!({
            "v": 1,
            "tenant_id": "other_tnt",
            "restored_epoch_id": 1,
            "client_prev_known_epoch": 1,
            "new_epoch_id": 2,
            "dr_challenge_nonce": "n",
            "client_timestamp": now_s,
            "client_signature_es256": "AA==",
        }),
    )
    .await;
    assert_eq!(resp_wt.status(), StatusCode::FORBIDDEN);

    // negative restored_epoch_id -> 422.
    let resp_neg_rest = post_ack(
        &owner_tok,
        "idem_neg_rest",
        json!({
            "v": 1,
            "tenant_id": TENANT,
            "restored_epoch_id": -1,
            "client_prev_known_epoch": 1,
            "new_epoch_id": 2,
            "dr_challenge_nonce": "n",
            "client_timestamp": now_s,
            "client_signature_es256": "AA==",
        }),
    )
    .await;
    assert_eq!(resp_neg_rest.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // negative client_prev_known_epoch -> 422.
    let resp_neg_prev = post_ack(
        &owner_tok,
        "idem_neg_prev",
        json!({
            "v": 1,
            "tenant_id": TENANT,
            "restored_epoch_id": 1,
            "client_prev_known_epoch": -1,
            "new_epoch_id": 2,
            "dr_challenge_nonce": "n",
            "client_timestamp": now_s,
            "client_signature_es256": "AA==",
        }),
    )
    .await;
    assert_eq!(resp_neg_prev.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // new_epoch_id != max + 1 -> 422.
    let resp_bad_new = post_ack(
        &owner_tok,
        "idem_bad_new",
        json!({
            "v": 1,
            "tenant_id": TENANT,
            "restored_epoch_id": 1,
            "client_prev_known_epoch": 2,
            "new_epoch_id": 9,
            "dr_challenge_nonce": "n",
            "client_timestamp": now_s,
            "client_signature_es256": "AA==",
        }),
    )
    .await;
    assert_eq!(resp_bad_new.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // client_timestamp skewed by +400s -> 401.
    let resp_skew = post_ack(
        &owner_tok,
        "idem_skew",
        json!({
            "v": 1,
            "tenant_id": TENANT,
            "restored_epoch_id": 1,
            "client_prev_known_epoch": 1,
            "new_epoch_id": 2,
            "dr_challenge_nonce": "n",
            "client_timestamp": now_s + 400,
            "client_signature_es256": "AA==",
        }),
    )
    .await;
    assert_eq!(resp_skew.status(), StatusCode::UNAUTHORIZED);

    // unknown device_id -> 403 device-not-found.
    let unknown_dev_tok = issue_token(
        &fx.seed,
        TENANT,
        OWNER_USER,
        "dev_does_not_exist",
        "ses_unk",
        1,
        fx.clock.as_ref(),
    );
    let resp_unk_dev = post_ack(
        &unknown_dev_tok,
        "idem_unk_dev",
        json!({
            "v": 1,
            "tenant_id": TENANT,
            "restored_epoch_id": 1,
            "client_prev_known_epoch": 1,
            "new_epoch_id": 2,
            "dr_challenge_nonce": "n",
            "client_timestamp": now_s,
            "client_signature_es256": "AA==",
        }),
    )
    .await;
    assert_eq!(resp_unk_dev.status(), StatusCode::FORBIDDEN);

    // invalid base64 in client_signature_es256 -> 403.
    let resp_bad_b64 = post_ack(
        &owner_tok,
        "idem_bad_b64",
        json!({
            "v": 1,
            "tenant_id": TENANT,
            "restored_epoch_id": 1,
            "client_prev_known_epoch": 1,
            "new_epoch_id": 2,
            "dr_challenge_nonce": "n",
            "client_timestamp": now_s,
            "client_signature_es256": "!!!not-base64!!!",
        }),
    )
    .await;
    assert_eq!(resp_bad_b64.status(), StatusCode::FORBIDDEN);

    // Valid signature with non-existent dr_challenge_nonce -> 409.
    let missing_nonce_payload = json!({
        "v": 1,
        "tenant_id": TENANT,
        "restored_epoch_id": 1,
        "client_prev_known_epoch": 1,
        "new_epoch_id": 2,
        "dr_challenge_nonce": "0000000000000000000000000000000000000000000000000000000000000000",
        "client_timestamp": now_s,
    });
    let missing_nonce_sig =
        sign_domain_jcs_es256(&fx.owner_hw_kp, tags::DR_ACK, &missing_nonce_payload).unwrap();
    let mut missing_nonce_body = missing_nonce_payload;
    missing_nonce_body["client_signature_es256"] = json!(STANDARD.encode(&missing_nonce_sig));
    let resp_missing_nonce = post_ack(&owner_tok, "idem_no_nonce", missing_nonce_body).await;
    assert_eq!(resp_missing_nonce.status(), StatusCode::CONFLICT);

    // Valid signature with dr_challenge_nonce issued for a different client_prev_known_epoch -> 409.
    let resp_ch = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit/dr-challenge")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "client_prev_known_epoch": 1 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ch.status(), StatusCode::OK);
    let ch = read_json_body(resp_ch).await;
    let nonce = ch["dr_challenge_nonce"].as_str().unwrap().to_owned();

    let wrong_ep_payload = json!({
        "v": 1,
        "tenant_id": TENANT,
        "restored_epoch_id": 1,
        "client_prev_known_epoch": 3,
        "new_epoch_id": 4,
        "dr_challenge_nonce": nonce,
        "client_timestamp": now_s,
    });
    let wrong_ep_sig =
        sign_domain_jcs_es256(&fx.owner_hw_kp, tags::DR_ACK, &wrong_ep_payload).unwrap();
    let mut wrong_ep_body = wrong_ep_payload;
    wrong_ep_body["client_signature_es256"] = json!(STANDARD.encode(&wrong_ep_sig));
    let resp_wrong_ep = post_ack(&owner_tok, "idem_wrong_ep", wrong_ep_body).await;
    assert_eq!(resp_wrong_ep.status(), StatusCode::CONFLICT);

    // Epoch state changed between dr-challenge and dr-ack -> 409.
    let mut nonces = Vec::new();
    for _ in 0..2 {
        let r = fx
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/audit/dr-challenge")
                    .header("authorization", format!("Bearer {owner_tok}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "client_prev_known_epoch": 1 }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let j = read_json_body(r).await;
        nonces.push(j["dr_challenge_nonce"].as_str().unwrap().to_owned());
    }
    let commit_payload = json!({
        "v": 1,
        "tenant_id": TENANT,
        "restored_epoch_id": 1,
        "client_prev_known_epoch": 1,
        "new_epoch_id": 2,
        "dr_challenge_nonce": nonces[0],
        "client_timestamp": now_s,
    });
    let commit_sig = sign_domain_jcs_es256(&fx.owner_hw_kp, tags::DR_ACK, &commit_payload).unwrap();
    let mut commit_body = commit_payload;
    commit_body["client_signature_es256"] = json!(STANDARD.encode(&commit_sig));
    assert_eq!(
        post_ack(&owner_tok, "idem_commit_first", commit_body)
            .await
            .status(),
        StatusCode::OK
    );

    let stale_payload = json!({
        "v": 1,
        "tenant_id": TENANT,
        "restored_epoch_id": 1,
        "client_prev_known_epoch": 1,
        "new_epoch_id": 2,
        "dr_challenge_nonce": nonces[1],
        "client_timestamp": now_s,
    });
    let stale_sig = sign_domain_jcs_es256(&fx.owner_hw_kp, tags::DR_ACK, &stale_payload).unwrap();
    let mut stale_body = stale_payload;
    stale_body["client_signature_es256"] = json!(STANDARD.encode(&stale_sig));
    let resp_stale = post_ack(&owner_tok, "idem_commit_stale", stale_body).await;
    assert_eq!(resp_stale.status(), StatusCode::CONFLICT);
}

#[test]
fn admin_negative_paths_and_error_conversions() {
    // 1. ServerError::from(serde_json::Error).
    let serde_err = serde_json::from_str::<Value>("{").expect_err("invalid JSON");
    let srv_err = ServerError::from(serde_err);
    assert!(matches!(srv_err, ServerError::Serde(_)));
    assert!(srv_err.to_string().contains("serialization error:"));

    let dir = TestTempDir::new("admin_neg");
    let data_dir = dir.join("data");
    let empty_data_dir = dir.join("empty_data");
    let staging_dir = dir.join("staging");
    let blobs_dir = data_dir.join("blobs");
    std::fs::create_dir_all(&blobs_dir).unwrap();
    std::fs::create_dir_all(&empty_data_dir).unwrap();
    std::fs::create_dir_all(&staging_dir).unwrap();

    let seed_path = dir.join("seed.json");
    let seed_b_path = dir.join("seed_b.json");
    write_mode(
        &seed_path,
        json!({ "mnemonic": TEST_MNEMONIC_24, "passphrase": "" })
            .to_string()
            .as_bytes(),
        0o600,
    );
    write_mode(
        &seed_b_path,
        json!({ "mnemonic": TEST_MNEMONIC_24, "passphrase": "rot-b" })
            .to_string()
            .as_bytes(),
        0o600,
    );
    let pw_path = dir.join("restic.pw");
    write_mode(&pw_path, b"pw-vector\n", 0o600);

    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let runner = FakeRunner::default();
    let mut empty = Cursor::new(Vec::<u8>::new());

    // Initialize vault for subcommand tests.
    let cmd_init = parse_admin(&[
        "nuka-server",
        "admin",
        "init-vault",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--seed-file",
        seed_path.to_str().unwrap(),
    ]);
    execute_admin(cmd_init, clock.clone(), &mut empty, &runner).expect("init-vault");

    // open_existing_pool missing vault -> NotFound.
    let cmd_missing_vault = parse_admin(&[
        "nuka-server",
        "admin",
        "audit-verify",
        "--data-dir",
        empty_data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--seed-file",
        seed_path.to_str().unwrap(),
    ]);
    let err = execute_admin(cmd_missing_vault, clock.clone(), &mut empty, &runner)
        .expect_err("missing vault must fail");
    assert!(matches!(err, ServerError::NotFound(_)));

    // 2. import-crl negative cases.
    let crl_sk = SigningKey::from_bytes(&[0x67u8; 32]);
    let crl_pk_hex = hex::encode(crl_sk.verifying_key().to_bytes());

    let valid_bundle_path = dir.join("crl_valid_fmt.json");
    let bad_sig_bundle = json!({
        "revoked_serials_hex": [],
        "issued_at_unix_secs": clock.now_unix_millis().div_euclid(1000),
        "max_age_days": 30,
        "signature_hex": hex::encode([0xabu8; 64]),
    });
    write_mode(
        &valid_bundle_path,
        bad_sig_bundle.to_string().as_bytes(),
        0o600,
    );

    // Bad hex in --crl-pubkey-hex.
    let cmd_bad_hex = parse_admin(&[
        "nuka-server",
        "admin",
        "import-crl",
        valid_bundle_path.to_str().unwrap(),
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--crl-pubkey-hex",
        "not_hex",
        "--seed-file",
        seed_path.to_str().unwrap(),
    ]);
    assert!(matches!(
        execute_admin(cmd_bad_hex, clock.clone(), &mut empty, &runner),
        Err(ServerError::InvalidInput(_))
    ));

    // Wrong length in --crl-pubkey-hex.
    let cmd_short_hex = parse_admin(&[
        "nuka-server",
        "admin",
        "import-crl",
        valid_bundle_path.to_str().unwrap(),
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--crl-pubkey-hex",
        "aabb",
        "--seed-file",
        seed_path.to_str().unwrap(),
    ]);
    assert!(matches!(
        execute_admin(cmd_short_hex, clock.clone(), &mut empty, &runner),
        Err(ServerError::InvalidInput(_))
    ));

    // Malformed bundle JSON.
    let bad_json_bundle = dir.join("crl_bad.json");
    write_mode(&bad_json_bundle, b"{", 0o600);
    let cmd_bad_bundle_json = parse_admin(&[
        "nuka-server",
        "admin",
        "import-crl",
        bad_json_bundle.to_str().unwrap(),
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--crl-pubkey-hex",
        &crl_pk_hex,
        "--seed-file",
        seed_path.to_str().unwrap(),
    ]);
    assert!(matches!(
        execute_admin(cmd_bad_bundle_json, clock.clone(), &mut empty, &runner),
        Err(ServerError::Serde(_))
    ));

    // Invalid bundle signature (valid 64-byte hex, wrong signature bytes).
    let cmd_bad_sig = parse_admin(&[
        "nuka-server",
        "admin",
        "import-crl",
        valid_bundle_path.to_str().unwrap(),
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--crl-pubkey-hex",
        &crl_pk_hex,
        "--seed-file",
        seed_path.to_str().unwrap(),
    ]);
    assert!(execute_admin(cmd_bad_sig, clock.clone(), &mut empty, &runner).is_err());

    // 3. backup now negative cases.
    // Missing --restic-password-file.
    let cmd_bk_no_pw = AdminCommand::Backup {
        action: BackupAction::Now {
            data_dir: data_dir.clone(),
            tenant_id: TENANT.to_owned(),
            staging_dir: staging_dir.clone(),
            restic_repo: Some("/tmp/fake-repo".to_owned()),
            restic_password_file: None,
            seed_file: Some(seed_path.clone()),
        },
    };
    assert!(matches!(
        execute_admin(cmd_bk_no_pw, clock.clone(), &mut empty, &runner),
        Err(ServerError::InvalidInput(_))
    ));

    // Empty --restic-repo "".
    let cmd_bk_empty_repo = AdminCommand::Backup {
        action: BackupAction::Now {
            data_dir: data_dir.clone(),
            tenant_id: TENANT.to_owned(),
            staging_dir: staging_dir.clone(),
            restic_repo: Some(String::new()),
            restic_password_file: Some(pw_path.clone()),
            seed_file: Some(seed_path.clone()),
        },
    };
    assert!(matches!(
        execute_admin(cmd_bk_empty_repo, clock.clone(), &mut empty, &runner),
        Err(ServerError::InvalidInput(_))
    ));

    // NUL byte in --restic-repo.
    let cmd_bk_nul_repo = AdminCommand::Backup {
        action: BackupAction::Now {
            data_dir: data_dir.clone(),
            tenant_id: TENANT.to_owned(),
            staging_dir: staging_dir.clone(),
            restic_repo: Some("/tmp/repo\0evil".to_owned()),
            restic_password_file: Some(pw_path.clone()),
            seed_file: Some(seed_path.clone()),
        },
    };
    assert!(matches!(
        execute_admin(cmd_bk_nul_repo, clock.clone(), &mut empty, &runner),
        Err(ServerError::InvalidInput(_))
    ));

    // Non-.nukb file and subdirectory inside blobs/ are skipped.
    std::fs::write(blobs_dir.join("ignore.txt"), b"ignored").unwrap();
    std::fs::create_dir_all(blobs_dir.join("nested")).unwrap();

    // Failing CommandRunner (status_code: 1) -> CommandFailed.
    let fail_runner = FailingRunner {
        status_code: 1,
        stdout: String::new(),
    };
    let cmd_bk_fail = AdminCommand::Backup {
        action: BackupAction::Now {
            data_dir: data_dir.clone(),
            tenant_id: TENANT.to_owned(),
            staging_dir: staging_dir.clone(),
            restic_repo: Some("/tmp/safe-repo".to_owned()),
            restic_password_file: Some(pw_path.clone()),
            seed_file: Some(seed_path.clone()),
        },
    };
    assert!(matches!(
        execute_admin(cmd_bk_fail, clock.clone(), &mut empty, &fail_runner),
        Err(ServerError::CommandFailed(_))
    ));

    // Non-JSON restic stdout -> raw_ok fallback.
    let raw_runner = FailingRunner {
        status_code: 0,
        stdout: "plain text ok".to_owned(),
    };
    let cmd_bk_raw = AdminCommand::Backup {
        action: BackupAction::Now {
            data_dir: data_dir.clone(),
            tenant_id: TENANT.to_owned(),
            staging_dir: staging_dir.clone(),
            restic_repo: Some("/tmp/safe-repo".to_owned()),
            restic_password_file: Some(pw_path),
            seed_file: Some(seed_path.clone()),
        },
    };
    let raw_out = execute_admin(cmd_bk_raw, clock.clone(), &mut empty, &raw_runner)
        .expect("backup now with non-JSON restic stdout");
    assert_eq!(raw_out["restic_result"]["raw_ok"], true);

    // 4. backup status on non-existent --staging-dir returns structured JSON with false flags.
    let missing_staging = dir.join("missing_staging");
    let cmd_bk_status_missing = parse_admin(&[
        "nuka-server",
        "admin",
        "backup",
        "status",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--staging-dir",
        missing_staging.to_str().unwrap(),
    ]);
    let st_out = execute_admin(cmd_bk_status_missing, clock.clone(), &mut empty, &runner)
        .expect("backup status on missing staging dir");
    assert_eq!(st_out["staging_dir_exists"], false);
    assert!(st_out["last_status"].is_null());

    // backup status with malformed backup_status.json -> Serde error.
    let bad_status_dir = dir.join("bad_status");
    std::fs::create_dir_all(&bad_status_dir).unwrap();
    write_mode(&bad_status_dir.join("backup_status.json"), b"{", 0o600);
    let cmd_bk_status_bad = parse_admin(&[
        "nuka-server",
        "admin",
        "backup",
        "status",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--staging-dir",
        bad_status_dir.to_str().unwrap(),
    ]);
    assert!(matches!(
        execute_admin(cmd_bk_status_bad, clock.clone(), &mut empty, &runner),
        Err(ServerError::Serde(_))
    ));

    // reencrypt resume without checkpoint -> NotFound; start with checkpoint -> Conflict.
    let cmd_re_no_ckpt = parse_admin(&[
        "nuka-server",
        "admin",
        "reencrypt",
        "resume",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--old-seed-file",
        seed_path.to_str().unwrap(),
        "--new-seed-file",
        seed_b_path.to_str().unwrap(),
    ]);
    assert!(matches!(
        execute_admin(cmd_re_no_ckpt, clock.clone(), &mut empty, &runner),
        Err(ServerError::NotFound(_))
    ));

    write_mode(&data_dir.join("reencrypt_checkpoint.json"), b"{}", 0o600);
    let cmd_re_dup_ckpt = parse_admin(&[
        "nuka-server",
        "admin",
        "reencrypt",
        "start",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--old-seed-file",
        seed_path.to_str().unwrap(),
        "--new-seed-file",
        seed_b_path.to_str().unwrap(),
    ]);
    assert!(matches!(
        execute_admin(cmd_re_dup_ckpt, clock.clone(), &mut empty, &runner),
        Err(ServerError::Conflict(_))
    ));

    // 5. export et64 --output and export sbom-info --output write valid 0600 JSON files.
    let et64_file = dir.join("out").join("et64.json");
    let sbom_file = dir.join("out").join("sbom_info.json");
    let cmd_et64_out = parse_admin(&[
        "nuka-server",
        "admin",
        "export",
        "et64",
        "--output",
        et64_file.to_str().unwrap(),
    ]);
    execute_admin(cmd_et64_out, clock.clone(), &mut empty, &runner).expect("export et64 --output");
    let et64_disk: Value =
        serde_json::from_slice(&std::fs::read(&et64_file).unwrap()).expect("valid et64 JSON");
    assert_eq!(et64_disk["standard"], "ET 64.4.d");

    let cmd_sbom_out = parse_admin(&[
        "nuka-server",
        "admin",
        "export",
        "sbom-info",
        "--output",
        sbom_file.to_str().unwrap(),
    ]);
    execute_admin(cmd_sbom_out, clock.clone(), &mut empty, &runner)
        .expect("export sbom-info --output");
    let sbom_disk: Value =
        serde_json::from_slice(&std::fs::read(&sbom_file).unwrap()).expect("valid sbom JSON");
    assert_eq!(sbom_disk["license"], "PolyForm-Noncommercial-1.0.0");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&et64_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&sbom_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // 6. OsCommandRunner: harmless Unix command succeeds; non-existent binary errors.
    let os_runner = OsCommandRunner;
    #[cfg(unix)]
    {
        let ok_out = os_runner
            .run("true", &[])
            .expect("OsCommandRunner true must succeed");
        assert_eq!(ok_out.status_code, 0);
    }
    let bad_bin_err = os_runner
        .run("nuka_nonexistent_binary_for_test_999", &[])
        .expect_err("non-existent binary must fail");
    assert!(matches!(bad_bin_err, ServerError::Io(_)));

    // 7. kill-switch with non-existent --sockets-dir and omitted --sockets-dir.
    let missing_sockets = dir.join("missing_sockets");
    let cmd_ks_missing = parse_admin(&[
        "nuka-server",
        "admin",
        "kill-switch",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--sockets-dir",
        missing_sockets.to_str().unwrap(),
        "--seed-file",
        seed_path.to_str().unwrap(),
    ]);
    let ks_out = execute_admin(cmd_ks_missing, clock.clone(), &mut empty, &runner)
        .expect("kill-switch with missing sockets-dir");
    assert_eq!(ks_out["sockets_removed"], 0);

    // kill-switch skips non-.sock files and subdirectories in --sockets-dir.
    let mix_sockets = dir.join("mix_sockets");
    std::fs::create_dir_all(mix_sockets.join("sub")).unwrap();
    std::fs::write(mix_sockets.join("keep.txt"), b"keep").unwrap();
    let cmd_ks_mix = parse_admin(&[
        "nuka-server",
        "admin",
        "kill-switch",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--sockets-dir",
        mix_sockets.to_str().unwrap(),
        "--seed-file",
        seed_path.to_str().unwrap(),
    ]);
    let ks_mix_out = execute_admin(cmd_ks_mix, clock.clone(), &mut empty, &runner)
        .expect("kill-switch with mixed sockets-dir");
    assert_eq!(ks_mix_out["sockets_removed"], 0);
    assert!(mix_sockets.join("keep.txt").exists());
    assert!(mix_sockets.join("sub").exists());

    // kill-switch with --sockets-dir omitted.
    let cmd_ks_none = parse_admin(&[
        "nuka-server",
        "admin",
        "kill-switch",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--tenant-id",
        TENANT,
        "--seed-file",
        seed_path.to_str().unwrap(),
    ]);
    let ks_none_out = execute_admin(cmd_ks_none, clock, &mut empty, &runner)
        .expect("kill-switch without sockets-dir");
    assert_eq!(ks_none_out["sockets_removed"], 0);
}
