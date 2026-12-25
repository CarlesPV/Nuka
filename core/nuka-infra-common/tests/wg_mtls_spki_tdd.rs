#![cfg(feature = "http-client")]
//! Gate 1 (TDD Red) test suite for `SAFEHTTP-02` (`blk-3d2bc5`):
//! `WgInternalPinned` SPKI SHA-256 pinning (primary + backup rotation) and mandatory
//! TLS 1.3 mTLS client certificate authentication in `SafeHttpClient`.
//!
//! Deterministic, zero external network (ephemeral `127.0.0.1:0` loopback only),
//! zero wall-clock calls, explicit `rustls::crypto::ring::default_provider()` (zero `aws-lc-*`),
//! and synthetic Ed25519 X.509 v3 DER fixtures built in-memory from fixed seeds.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use nuka_infra_common::http_client::{
    SafeHttpClient, SafeHttpConfig, SafeHttpError, SafeHttpProfile, WgClientIdentity,
    WgInternalTlsConfig, compute_spki_sha256_from_der,
};
use ring::digest::{SHA256, digest};
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const VALID_NOT_BEFORE: &str = "200101000000Z";
const VALID_NOT_AFTER: &str = "491231235959Z";
const FUTURE_NOT_BEFORE: &str = "450101000000Z";
const EXPIRED_NOT_AFTER: &str = "210101000000Z";

const SERVER_SEED_PRIMARY: [u8; 32] = [0x11; 32];
const SERVER_SEED_BACKUP: [u8; 32] = [0x22; 32];
const SERVER_SEED_UNPINNED: [u8; 32] = [0x33; 32];
const CLIENT_CA_SEED: [u8; 32] = [0x44; 32];
const CLIENT_LEAF_SEED: [u8; 32] = [0x55; 32];
const UNTRUSTED_CA_SEED: [u8; 32] = [0x66; 32];
const UNTRUSTED_LEAF_SEED: [u8; 32] = [0x77; 32];

const PING_MSG: &[u8] = b"NUKA-WG-PING";
const PONG_MSG: &[u8] = b"NUKA-WG-PONG";

// ---------------------------------------------------------------------------
// Minimal deterministic DER / X.509 v3 / PKCS#8 v1 Ed25519 test fixtures
// ---------------------------------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, ((len >> 8) & 0xff) as u8, (len & 0xff) as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_concat(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    der_tlv(0x30, &der_concat(parts))
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    der_tlv(0x31, &der_concat(parts))
}

fn der_oid(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, bytes)
}

fn der_int_positive(bytes: &[u8]) -> Vec<u8> {
    let mut trimmed = bytes;
    while trimmed.len() > 1 && trimmed[0] == 0 {
        trimmed = &trimmed[1..];
    }
    let mut val = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.is_empty() {
        val.push(0);
    } else {
        if (trimmed[0] & 0x80) != 0 {
            val.push(0);
        }
        val.extend_from_slice(trimmed);
    }
    der_tlv(0x02, &val)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut val = Vec::with_capacity(1 + bytes.len());
    val.push(0x00);
    val.extend_from_slice(bytes);
    der_tlv(0x03, &val)
}

fn der_explicit(tag_num: u8, content: &[u8]) -> Vec<u8> {
    der_tlv(0xA0 | tag_num, content)
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0C, s.as_bytes())
}

fn der_utctime(s: &str) -> Vec<u8> {
    der_tlv(0x17, s.as_bytes())
}

fn der_bool_true() -> Vec<u8> {
    vec![0x01, 0x01, 0xFF]
}

fn ed25519_alg_id() -> Vec<u8> {
    // OID 1.3.101.112 (id-Ed25519), no parameters per RFC 8410.
    der_seq(&[der_oid(&[0x2B, 0x65, 0x70])])
}

fn name_cn(cn: &str) -> Vec<u8> {
    // OID 2.5.4.3 (commonName)
    der_seq(&[der_set(&[der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_utf8_string(cn),
    ])])])
}

fn spki_ed25519(public_key_bytes: &[u8]) -> Vec<u8> {
    der_seq(&[ed25519_alg_id(), der_bit_string(public_key_bytes)])
}

fn pkcs8_v1_ed25519(seed: &[u8; 32]) -> Vec<u8> {
    let inner_key = der_tlv(0x04, seed);
    der_seq(&[
        der_int_positive(&[0]),
        ed25519_alg_id(),
        der_tlv(0x04, &inner_key),
    ])
}

fn der_extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut parts = vec![der_oid(oid)];
    if critical {
        parts.push(der_bool_true());
    }
    parts.push(der_tlv(0x04, value_der));
    der_seq(&parts)
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn to_hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

struct GeneratedIdentity {
    cert_der: Vec<u8>,
    pkcs8_der: Vec<u8>,
    spki_sha256: [u8; 32],
    keypair: Ed25519KeyPair,
}

struct TestCertSpec<'a> {
    subject_seed: &'a [u8; 32],
    serial: u8,
    subject_cn: &'a str,
    issuer_cn: &'a str,
    issuer_keypair: Option<&'a Ed25519KeyPair>,
    not_before: &'a str,
    not_after: &'a str,
    is_ca: bool,
    san_dns: Option<&'a str>,
    eku_oid: Option<&'a [u8]>,
}

fn generate_cert(spec: TestCertSpec<'_>) -> GeneratedIdentity {
    let pkcs8_der = pkcs8_v1_ed25519(spec.subject_seed);
    let keypair =
        Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pkcs8_der).expect("valid Ed25519 PKCS#8");
    let pub_bytes = keypair.public_key().as_ref();
    let spki_der = spki_ed25519(pub_bytes);
    let spki_sha256 = sha256_bytes(&spki_der);

    let mut exts = Vec::new();
    // basicConstraints (2.5.29.19), critical
    let bc_val = if spec.is_ca {
        der_seq(&[der_bool_true()])
    } else {
        der_seq(&[])
    };
    exts.push(der_extension(&[0x55, 0x1D, 0x13], true, &bc_val));

    // keyUsage (2.5.29.15), critical
    let ku_val = if spec.is_ca {
        // keyCertSign (bit 5) | cRLSign (bit 6)
        vec![0x03, 0x02, 0x01, 0x06]
    } else {
        // digitalSignature (bit 0)
        vec![0x03, 0x02, 0x07, 0x80]
    };
    exts.push(der_extension(&[0x55, 0x1D, 0x0F], true, &ku_val));

    if let Some(oid) = spec.eku_oid {
        // extendedKeyUsage (2.5.29.37)
        let eku_val = der_seq(&[der_oid(oid)]);
        exts.push(der_extension(&[0x55, 0x1D, 0x25], false, &eku_val));
    }

    if let Some(dns) = spec.san_dns {
        // subjectAltName (2.5.29.17): dNSName is context-specific primitive [2] (0x82)
        let san_val = der_seq(&[der_tlv(0x82, dns.as_bytes())]);
        exts.push(der_extension(&[0x55, 0x1D, 0x11], false, &san_val));
    }

    let tbs = der_seq(&[
        der_explicit(0, &der_int_positive(&[2])),
        der_int_positive(&[spec.serial]),
        ed25519_alg_id(),
        name_cn(spec.issuer_cn),
        der_seq(&[der_utctime(spec.not_before), der_utctime(spec.not_after)]),
        name_cn(spec.subject_cn),
        spki_der,
        der_explicit(3, &der_seq(&exts)),
    ]);

    let signer = spec.issuer_keypair.unwrap_or(&keypair);
    let sig = signer.sign(&tbs);
    let cert_der = der_seq(&[tbs, ed25519_alg_id(), der_bit_string(sig.as_ref())]);

    GeneratedIdentity {
        cert_der,
        pkcs8_der,
        spki_sha256,
        keypair,
    }
}

fn generate_server_cert_with_window(
    seed: &[u8; 32],
    serial: u8,
    not_before: &str,
    not_after: &str,
) -> GeneratedIdentity {
    // id-kp-serverAuth: 1.3.6.1.5.5.7.3.1
    generate_cert(TestCertSpec {
        subject_seed: seed,
        serial,
        subject_cn: "wg.internal",
        issuer_cn: "wg.internal",
        issuer_keypair: None,
        not_before,
        not_after,
        is_ca: false,
        san_dns: Some("wg.internal"),
        eku_oid: Some(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]),
    })
}

fn generate_server_cert(seed: &[u8; 32], serial: u8, not_after: &str) -> GeneratedIdentity {
    generate_server_cert_with_window(seed, serial, VALID_NOT_BEFORE, not_after)
}

fn generate_client_ca_and_leaf(
    ca_seed: &[u8; 32],
    leaf_seed: &[u8; 32],
    ca_cn: &str,
    leaf_cn: &str,
) -> (GeneratedIdentity, GeneratedIdentity) {
    let ca = generate_cert(TestCertSpec {
        subject_seed: ca_seed,
        serial: 10,
        subject_cn: ca_cn,
        issuer_cn: ca_cn,
        issuer_keypair: None,
        not_before: VALID_NOT_BEFORE,
        not_after: VALID_NOT_AFTER,
        is_ca: true,
        san_dns: None,
        eku_oid: None,
    });
    // id-kp-clientAuth: 1.3.6.1.5.5.7.3.2
    let leaf = generate_cert(TestCertSpec {
        subject_seed: leaf_seed,
        serial: 11,
        subject_cn: leaf_cn,
        issuer_cn: ca_cn,
        issuer_keypair: Some(&ca.keypair),
        not_before: VALID_NOT_BEFORE,
        not_after: VALID_NOT_AFTER,
        is_ca: false,
        san_dns: Some(leaf_cn),
        eku_oid: Some(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]),
    });
    (ca, leaf)
}

fn build_server_config(
    server: &GeneratedIdentity,
    trusted_client_ca_der: &[u8],
    protocol_versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<ServerConfig> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_roots = RootCertStore::empty();
    client_roots
        .add(CertificateDer::from(trusted_client_ca_der.to_vec()))
        .expect("valid client CA cert");

    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider))
            .build()
            .expect("valid WebPkiClientVerifier");

    let server_chain = vec![CertificateDer::from(server.cert_der.clone())];
    let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server.pkcs8_der.clone()));

    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(protocol_versions)
        .expect("protocol versions supported")
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(server_chain, server_key)
        .expect("valid server TLS config");

    Arc::new(cfg)
}

fn build_wg_client_config(
    primary_pin: [u8; 32],
    backup_pin: Option<[u8; 32]>,
    client_leaf: &GeneratedIdentity,
    client_ca: &GeneratedIdentity,
) -> SafeHttpConfig {
    let wg_tls = WgInternalTlsConfig::new(
        primary_pin,
        backup_pin,
        vec![client_leaf.cert_der.clone(), client_ca.cert_der.clone()],
        client_leaf.pkcs8_der.clone(),
    );
    SafeHttpConfig::for_profile(SafeHttpProfile::WgInternalPinned).with_wg_tls(wg_tls)
}

async fn write_all_stream<S: AsyncWrite + Unpin>(
    stream: &mut S,
    mut data: &[u8],
) -> io::Result<()> {
    while !data.is_empty() {
        let written = poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, data)).await?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            ));
        }
        data = &data[written..];
    }
    poll_fn(|cx| Pin::new(&mut *stream).poll_flush(cx)).await
}

async fn read_exact_stream<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let mut read_buf = ReadBuf::new(&mut buf[filled..]);
        poll_fn(|cx| Pin::new(&mut *stream).poll_read(cx, &mut read_buf)).await?;
        let n = read_buf.filled().len();
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "early eof"));
        }
        filled += n;
    }
    Ok(())
}

async fn spawn_mtls_echo_server(
    server_cfg: Arc<ServerConfig>,
) -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let acceptor = TlsAcceptor::from(server_cfg);
    let handle = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await?;
        let mut tls = acceptor.accept(tcp).await?;
        let mut req = [0u8; PING_MSG.len()];
        read_exact_stream(&mut tls, &mut req).await?;
        if req != PING_MSG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected ping payload",
            ));
        }
        write_all_stream(&mut tls, PONG_MSG).await?;
        Ok(())
    });
    (addr, handle)
}

fn wg_server_name() -> ServerName<'static> {
    ServerName::try_from("wg.internal").expect("valid DNS server name")
}

// ---------------------------------------------------------------------------
// 1. Fail-closed config validation & SPKI helper
// ---------------------------------------------------------------------------

#[test]
fn wg_internal_pinned_fails_closed_on_missing_or_invalid_tls_config() {
    let server = generate_server_cert(&SERVER_SEED_PRIMARY, 1, VALID_NOT_AFTER);
    let (client_ca, client_leaf) = generate_client_ca_and_leaf(
        &CLIENT_CA_SEED,
        &CLIENT_LEAF_SEED,
        "nuka-client-ca.internal",
        "nuka-client.internal",
    );

    // compute_spki_sha256_from_der matches SHA-256 of SPKI DER
    let computed = compute_spki_sha256_from_der(&server.cert_der).expect("valid cert DER");
    assert_eq!(computed, server.spki_sha256);

    // Malformed DER and trailing bytes rejected
    assert!(compute_spki_sha256_from_der(b"not-a-der-cert").is_err());
    let mut with_trailing = server.cert_der.clone();
    with_trailing.push(0x00);
    assert!(compute_spki_sha256_from_der(&with_trailing).is_err());

    // 1. WgInternalPinned with wg_tls: None
    let mut no_tls = SafeHttpConfig::for_profile(SafeHttpProfile::WgInternalPinned);
    no_tls.wg_tls = None;
    assert!(matches!(
        SafeHttpClient::new(no_tls),
        Err(SafeHttpError::TlsConfig(_))
    ));

    // 2. All-zero primary_spki_sha256
    let zero_primary = build_wg_client_config([0u8; 32], None, &client_leaf, &client_ca);
    assert!(matches!(
        SafeHttpClient::new(zero_primary),
        Err(SafeHttpError::TlsConfig(_))
    ));

    // 3. All-zero backup_spki_sha256
    let zero_backup = build_wg_client_config(
        server.spki_sha256,
        Some([0u8; 32]),
        &client_leaf,
        &client_ca,
    );
    assert!(matches!(
        SafeHttpClient::new(zero_backup),
        Err(SafeHttpError::TlsConfig(_))
    ));

    // 4a. Empty cert_chain_der
    let empty_chain = SafeHttpConfig::for_profile(SafeHttpProfile::WgInternalPinned).with_wg_tls(
        WgInternalTlsConfig::new(
            server.spki_sha256,
            None,
            Vec::new(),
            client_leaf.pkcs8_der.clone(),
        ),
    );
    assert!(matches!(
        SafeHttpClient::new(empty_chain),
        Err(SafeHttpError::TlsConfig(_))
    ));

    // 4b. Malformed cert DER
    let bad_cert = SafeHttpConfig::for_profile(SafeHttpProfile::WgInternalPinned).with_wg_tls(
        WgInternalTlsConfig::new(
            server.spki_sha256,
            None,
            vec![vec![0xDE, 0xAD, 0xBE, 0xEF]],
            client_leaf.pkcs8_der.clone(),
        ),
    );
    assert!(matches!(
        SafeHttpClient::new(bad_cert),
        Err(SafeHttpError::TlsConfig(_))
    ));

    // 4c. Empty private_key_pkcs8_der
    let empty_key = SafeHttpConfig::for_profile(SafeHttpProfile::WgInternalPinned).with_wg_tls(
        WgInternalTlsConfig::new(
            server.spki_sha256,
            None,
            vec![client_leaf.cert_der.clone()],
            Vec::new(),
        ),
    );
    assert!(matches!(
        SafeHttpClient::new(empty_key),
        Err(SafeHttpError::TlsConfig(_))
    ));

    // 4d. Invalid private_key_pkcs8_der
    let bad_key = SafeHttpConfig::for_profile(SafeHttpProfile::WgInternalPinned).with_wg_tls(
        WgInternalTlsConfig::new(
            server.spki_sha256,
            None,
            vec![client_leaf.cert_der.clone()],
            vec![0x01, 0x02, 0x03, 0x04],
        ),
    );
    assert!(matches!(
        SafeHttpClient::new(bad_key),
        Err(SafeHttpError::TlsConfig(_))
    ));

    // 5. Non-WgInternalPinned profile with wg_tls: Some(...)
    let non_wg = SafeHttpConfig::for_profile(SafeHttpProfile::PublicStrict).with_wg_tls(
        WgInternalTlsConfig::new(
            server.spki_sha256,
            None,
            vec![client_leaf.cert_der.clone(), client_ca.cert_der.clone()],
            client_leaf.pkcs8_der.clone(),
        ),
    );
    assert!(matches!(
        SafeHttpClient::new(non_wg),
        Err(SafeHttpError::TlsConfig(_))
    ));
}

#[test]
fn wg_internal_pinned_rejects_mismatched_client_cert_and_private_key() {
    let server = generate_server_cert(&SERVER_SEED_PRIMARY, 1, VALID_NOT_AFTER);
    let (client_ca, client_leaf) = generate_client_ca_and_leaf(
        &CLIENT_CA_SEED,
        &CLIENT_LEAF_SEED,
        "nuka-client-ca.internal",
        "nuka-client.internal",
    );
    let (_other_ca, other_leaf) = generate_client_ca_and_leaf(
        &UNTRUSTED_CA_SEED,
        &UNTRUSTED_LEAF_SEED,
        "other-client-ca.internal",
        "other-client.internal",
    );

    let mismatched = SafeHttpConfig::for_profile(SafeHttpProfile::WgInternalPinned).with_wg_tls(
        WgInternalTlsConfig::new(
            server.spki_sha256,
            None,
            vec![client_leaf.cert_der.clone(), client_ca.cert_der.clone()],
            other_leaf.pkcs8_der.clone(),
        ),
    );
    assert!(matches!(
        SafeHttpClient::new(mismatched),
        Err(SafeHttpError::TlsConfig(_))
    ));
}

// ---------------------------------------------------------------------------
// 2. Debug redaction of client private key
// ---------------------------------------------------------------------------

#[test]
fn wg_tls_config_debug_redacts_private_key() {
    let server = generate_server_cert(&SERVER_SEED_PRIMARY, 1, VALID_NOT_AFTER);
    let (client_ca, client_leaf) = generate_client_ca_and_leaf(
        &CLIENT_CA_SEED,
        &CLIENT_LEAF_SEED,
        "nuka-client-ca.internal",
        "nuka-client.internal",
    );

    let wg_tls = WgInternalTlsConfig::new(
        server.spki_sha256,
        None,
        vec![client_leaf.cert_der.clone(), client_ca.cert_der.clone()],
        client_leaf.pkcs8_der.clone(),
    );
    let identity: &WgClientIdentity = &wg_tls.client_identity;

    let id_dbg = format!("{identity:?}");
    let cfg_dbg = format!("{wg_tls:?}");

    assert!(
        id_dbg.contains("[REDACTED]"),
        "WgClientIdentity Debug must contain [REDACTED]: {id_dbg}"
    );
    assert!(
        cfg_dbg.contains("[REDACTED]"),
        "WgInternalTlsConfig Debug must contain [REDACTED]: {cfg_dbg}"
    );

    let key_seed_hex = to_hex_lower(&CLIENT_LEAF_SEED);
    let key_seed_hex_upper = key_seed_hex.to_ascii_uppercase();
    let key_seed_dec = format!("{:?}", &CLIENT_LEAF_SEED[..]);

    for dbg in [&id_dbg, &cfg_dbg] {
        let dbg_lower = dbg.to_ascii_lowercase();
        assert!(
            !dbg_lower.contains(&key_seed_hex),
            "Debug leaked lowercase hex private key seed"
        );
        assert!(
            !dbg.contains(&key_seed_hex_upper),
            "Debug leaked uppercase hex private key seed"
        );
        assert!(
            !dbg.contains(&key_seed_dec),
            "Debug leaked raw byte array of private key seed"
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Real loopback TLS 1.3 mTLS + SPKI pinning tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn wg_tls13_mtls_succeeds_with_matching_primary_spki_pin() {
    let server = generate_server_cert(&SERVER_SEED_PRIMARY, 1, VALID_NOT_AFTER);
    let (client_ca, client_leaf) = generate_client_ca_and_leaf(
        &CLIENT_CA_SEED,
        &CLIENT_LEAF_SEED,
        "nuka-client-ca.internal",
        "nuka-client.internal",
    );

    let server_cfg = build_server_config(&server, &client_ca.cert_der, &[&rustls::version::TLS13]);
    let (addr, server_handle) = spawn_mtls_echo_server(server_cfg).await;

    let client = SafeHttpClient::new(build_wg_client_config(
        server.spki_sha256,
        None,
        &client_leaf,
        &client_ca,
    ))
    .expect("valid WgInternalPinned client");

    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect loopback");
    let mut tls = client
        .tls_connector()
        .connect(wg_server_name(), tcp)
        .await
        .expect("TLS 1.3 mTLS handshake succeeds with matching primary pin");

    let (_io, conn) = tls.get_ref();
    assert_eq!(
        conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3),
        "WgInternalPinned must negotiate TLS 1.3"
    );

    write_all_stream(&mut tls, PING_MSG)
        .await
        .expect("send ping");
    let mut resp = [0u8; PONG_MSG.len()];
    read_exact_stream(&mut tls, &mut resp)
        .await
        .expect("read pong");
    assert_eq!(&resp, PONG_MSG);

    server_handle
        .await
        .expect("server task joined")
        .expect("server exchange ok");
}

#[tokio::test]
async fn wg_tls13_mtls_succeeds_with_matching_backup_spki_pin_for_rotation() {
    let server_primary = generate_server_cert(&SERVER_SEED_PRIMARY, 1, VALID_NOT_AFTER);
    let server_rotated = generate_server_cert(&SERVER_SEED_BACKUP, 2, VALID_NOT_AFTER);
    assert_ne!(server_primary.spki_sha256, server_rotated.spki_sha256);

    let (client_ca, client_leaf) = generate_client_ca_and_leaf(
        &CLIENT_CA_SEED,
        &CLIENT_LEAF_SEED,
        "nuka-client-ca.internal",
        "nuka-client.internal",
    );

    let server_cfg = build_server_config(
        &server_rotated,
        &client_ca.cert_der,
        &[&rustls::version::TLS13],
    );
    let (addr, server_handle) = spawn_mtls_echo_server(server_cfg).await;

    let client = SafeHttpClient::new(build_wg_client_config(
        server_primary.spki_sha256,
        Some(server_rotated.spki_sha256),
        &client_leaf,
        &client_ca,
    ))
    .expect("valid WgInternalPinned client with backup pin");

    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect loopback");
    let mut tls = client
        .tls_connector()
        .connect(wg_server_name(), tcp)
        .await
        .expect("TLS 1.3 mTLS handshake succeeds with matching backup pin");

    write_all_stream(&mut tls, PING_MSG)
        .await
        .expect("send ping");
    let mut resp = [0u8; PONG_MSG.len()];
    read_exact_stream(&mut tls, &mut resp)
        .await
        .expect("read pong");
    assert_eq!(&resp, PONG_MSG);

    server_handle
        .await
        .expect("server task joined")
        .expect("server exchange ok");
}

#[tokio::test]
async fn wg_tls13_mtls_rejects_mismatched_spki_pin() {
    let server_pinned = generate_server_cert(&SERVER_SEED_PRIMARY, 1, VALID_NOT_AFTER);
    let server_wrong = generate_server_cert(&SERVER_SEED_UNPINNED, 3, VALID_NOT_AFTER);
    assert_ne!(server_pinned.spki_sha256, server_wrong.spki_sha256);

    let (client_ca, client_leaf) = generate_client_ca_and_leaf(
        &CLIENT_CA_SEED,
        &CLIENT_LEAF_SEED,
        "nuka-client-ca.internal",
        "nuka-client.internal",
    );

    let server_cfg = build_server_config(
        &server_wrong,
        &client_ca.cert_der,
        &[&rustls::version::TLS13],
    );
    let (addr, server_handle) = spawn_mtls_echo_server(server_cfg).await;

    let client = SafeHttpClient::new(build_wg_client_config(
        server_pinned.spki_sha256,
        None,
        &client_leaf,
        &client_ca,
    ))
    .expect("valid WgInternalPinned client");

    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect loopback");
    let res = client.tls_connector().connect(wg_server_name(), tcp).await;
    assert!(
        res.is_err(),
        "client must reject mismatched server SPKI pin"
    );

    let _ = server_handle.await;
}

#[tokio::test]
async fn wg_tls13_mtls_rejects_expired_server_certificate_even_when_spki_matches() {
    let expired_server = generate_server_cert(&SERVER_SEED_PRIMARY, 4, EXPIRED_NOT_AFTER);
    let (client_ca, client_leaf) = generate_client_ca_and_leaf(
        &CLIENT_CA_SEED,
        &CLIENT_LEAF_SEED,
        "nuka-client-ca.internal",
        "nuka-client.internal",
    );

    let server_cfg = build_server_config(
        &expired_server,
        &client_ca.cert_der,
        &[&rustls::version::TLS13],
    );
    let (addr, server_handle) = spawn_mtls_echo_server(server_cfg).await;

    let client = SafeHttpClient::new(build_wg_client_config(
        expired_server.spki_sha256,
        None,
        &client_leaf,
        &client_ca,
    ))
    .expect("valid WgInternalPinned client");

    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect loopback");
    let res = client.tls_connector().connect(wg_server_name(), tcp).await;
    assert!(
        res.is_err(),
        "client must reject expired server cert even when SPKI matches pin"
    );

    let _ = server_handle.await;
}

#[tokio::test]
async fn wg_tls13_mtls_rejects_not_yet_valid_server_certificate() {
    let future_server = generate_server_cert_with_window(
        &SERVER_SEED_PRIMARY,
        5,
        FUTURE_NOT_BEFORE,
        VALID_NOT_AFTER,
    );
    let (client_ca, client_leaf) = generate_client_ca_and_leaf(
        &CLIENT_CA_SEED,
        &CLIENT_LEAF_SEED,
        "nuka-client-ca.internal",
        "nuka-client.internal",
    );

    let server_cfg = build_server_config(
        &future_server,
        &client_ca.cert_der,
        &[&rustls::version::TLS13],
    );
    let (addr, server_handle) = spawn_mtls_echo_server(server_cfg).await;

    let client = SafeHttpClient::new(build_wg_client_config(
        future_server.spki_sha256,
        None,
        &client_leaf,
        &client_ca,
    ))
    .expect("valid WgInternalPinned client");

    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect loopback");
    let res = client.tls_connector().connect(wg_server_name(), tcp).await;
    assert!(
        res.is_err(),
        "client must reject not-yet-valid server cert even when SPKI matches pin"
    );

    let _ = server_handle.await;
}

#[tokio::test]
async fn wg_tls13_mtls_rejects_untrusted_client_certificate_on_server() {
    let server = generate_server_cert(&SERVER_SEED_PRIMARY, 1, VALID_NOT_AFTER);
    let (trusted_ca, _trusted_leaf) = generate_client_ca_and_leaf(
        &CLIENT_CA_SEED,
        &CLIENT_LEAF_SEED,
        "nuka-client-ca.internal",
        "nuka-client.internal",
    );
    let (untrusted_ca, untrusted_leaf) = generate_client_ca_and_leaf(
        &UNTRUSTED_CA_SEED,
        &UNTRUSTED_LEAF_SEED,
        "evil-client-ca.internal",
        "evil-client.internal",
    );

    let server_cfg = build_server_config(&server, &trusted_ca.cert_der, &[&rustls::version::TLS13]);
    let (addr, server_handle) = spawn_mtls_echo_server(server_cfg).await;

    let client = SafeHttpClient::new(build_wg_client_config(
        server.spki_sha256,
        None,
        &untrusted_leaf,
        &untrusted_ca,
    ))
    .expect("client builds with untrusted identity");

    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect loopback");
    let client_outcome = match client.tls_connector().connect(wg_server_name(), tcp).await {
        Err(e) => Err(e),
        Ok(mut tls) => {
            // In TLS 1.3 the server may emit the client-cert alert after client Finished.
            let _ = write_all_stream(&mut tls, PING_MSG).await;
            let mut resp = [0u8; PONG_MSG.len()];
            read_exact_stream(&mut tls, &mut resp).await
        }
    };
    assert!(
        client_outcome.is_err(),
        "client exchange must fail when server rejects untrusted client certificate"
    );

    let server_res = server_handle.await.expect("server task joined");
    assert!(
        server_res.is_err(),
        "server must reject untrusted client certificate during mTLS"
    );
}

#[tokio::test]
async fn wg_tls13_mtls_rejects_tls12_only_server() {
    let server = generate_server_cert(&SERVER_SEED_PRIMARY, 1, VALID_NOT_AFTER);
    let (client_ca, client_leaf) = generate_client_ca_and_leaf(
        &CLIENT_CA_SEED,
        &CLIENT_LEAF_SEED,
        "nuka-client-ca.internal",
        "nuka-client.internal",
    );

    let server_cfg = build_server_config(&server, &client_ca.cert_der, &[&rustls::version::TLS12]);
    let (addr, server_handle) = spawn_mtls_echo_server(server_cfg).await;

    let client = SafeHttpClient::new(build_wg_client_config(
        server.spki_sha256,
        None,
        &client_leaf,
        &client_ca,
    ))
    .expect("valid WgInternalPinned client");

    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect loopback");
    let res = client.tls_connector().connect(wg_server_name(), tcp).await;
    assert!(
        res.is_err(),
        "WgInternalPinned client must reject TLS 1.2-only server"
    );

    let _ = server_handle.await;
}
