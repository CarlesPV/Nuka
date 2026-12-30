//! `SafeHttpClient` SSRF isolation profiles, IP pinning validation, redirect hop guard,
//! cross-origin credential stripping, and hardened default security headers.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use reqwest::header::{HeaderName, HeaderValue};
use reqwest::{Client, Response, redirect};
use rustls::client::ResolvesClientCert;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as RustlsError, PeerIncompatible,
    RootCertStore, SignatureScheme,
};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio_rustls::TlsConnector;
use url::{Host, Url};
use zeroize::Zeroizing;

/// Isolated egress profiles enforced by `SafeHttpClient`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SafeHttpProfile {
    LanHa,
    LoopbackSearxng,
    LoopbackQdrant,
    WgInternalPinned,
    CorporateIntranetAllowlist,
    PublicStrict,
}

impl SafeHttpProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LanHa => "lan_ha",
            Self::LoopbackSearxng => "loopback_searxng",
            Self::LoopbackQdrant => "loopback_qdrant",
            Self::WgInternalPinned => "wg_internal_pinned",
            Self::CorporateIntranetAllowlist => "corporate_intranet_allowlist",
            Self::PublicStrict => "public_strict",
        }
    }

    const fn requires_https(self) -> bool {
        matches!(
            self,
            Self::PublicStrict | Self::WgInternalPinned | Self::CorporateIntranetAllowlist
        )
    }
}

struct SpkiHex<'a>(&'a [u8; 32]);

impl fmt::Debug for SpkiHex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Client mTLS identity (X.509 DER certificate chain + zeroized PKCS#8 private key).
#[derive(Clone)]
pub struct WgClientIdentity {
    pub cert_chain_der: Vec<Vec<u8>>,
    pub private_key_pkcs8_der: Zeroizing<Vec<u8>>,
}

impl PartialEq for WgClientIdentity {
    fn eq(&self, other: &Self) -> bool {
        if self.cert_chain_der != other.cert_chain_der {
            return false;
        }
        let a = self.private_key_pkcs8_der.as_slice();
        let b = other.private_key_pkcs8_der.as_slice();
        a.len() == b.len() && bool::from(a.ct_eq(b))
    }
}

impl Eq for WgClientIdentity {}

impl fmt::Debug for WgClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WgClientIdentity")
            .field("cert_chain_len", &self.cert_chain_der.len())
            .field("private_key_pkcs8_der", &"[REDACTED]")
            .finish()
    }
}

/// SPKI SHA-256 pinning and mTLS client configuration for `SafeHttpProfile::WgInternalPinned`.
///
/// Pins (`primary_spki_sha256` and optional `backup_spki_sha256`) MUST be the SHA-256 digests
/// of the leaf server certificate's SubjectPublicKeyInfo (DER); intermediate and root CAs are
/// not matched or trusted by the verifier.
#[derive(Clone, PartialEq, Eq)]
pub struct WgInternalTlsConfig {
    pub primary_spki_sha256: [u8; 32],
    pub backup_spki_sha256: Option<[u8; 32]>,
    pub client_identity: WgClientIdentity,
}

impl WgInternalTlsConfig {
    pub fn new(
        primary_spki_sha256: [u8; 32],
        backup_spki_sha256: Option<[u8; 32]>,
        cert_chain_der: Vec<Vec<u8>>,
        private_key_pkcs8_der: Vec<u8>,
    ) -> Self {
        Self {
            primary_spki_sha256,
            backup_spki_sha256,
            client_identity: WgClientIdentity {
                cert_chain_der,
                private_key_pkcs8_der: Zeroizing::new(private_key_pkcs8_der),
            },
        }
    }
}

impl fmt::Debug for WgInternalTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WgInternalTlsConfig")
            .field("primary_spki_sha256", &SpkiHex(&self.primary_spki_sha256))
            .field(
                "backup_spki_sha256",
                &self.backup_spki_sha256.as_ref().map(SpkiHex),
            )
            .field("client_identity", &self.client_identity)
            .finish()
    }
}

/// Extracts the SHA-256 digest of the SubjectPublicKeyInfo (SPKI) from a DER-encoded X.509 cert.
/// Rejects malformed DER and trailing bytes.
pub fn compute_spki_sha256_from_der(cert_der: &[u8]) -> Result<[u8; 32], SafeHttpError> {
    let (rem, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| SafeHttpError::TlsConfig(format!("invalid X.509 certificate DER: {e}")))?;
    if !rem.is_empty() {
        return Err(SafeHttpError::TlsConfig(
            "X.509 certificate DER contains trailing bytes".to_owned(),
        ));
    }
    let spki_raw = cert.public_key().raw;
    let digest = ring::digest::digest(&ring::digest::SHA256, spki_raw);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    Ok(out)
}

/// Configuration for profile-scoped SSRF validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeHttpConfig {
    pub profile: SafeHttpProfile,
    pub ha_port: u16,
    pub corporate_allowlist: Vec<IpNet>,
    pub max_redirects: usize,
    pub connect_timeout: Duration,
    pub timeout: Duration,
    pub wg_tls: Option<WgInternalTlsConfig>,
}

impl SafeHttpConfig {
    pub fn for_profile(profile: SafeHttpProfile) -> Self {
        Self {
            profile,
            ha_port: 8123,
            corporate_allowlist: Vec::new(),
            max_redirects: 5,
            connect_timeout: Duration::from_secs(10),
            timeout: Duration::from_secs(30),
            wg_tls: None,
        }
    }

    pub fn with_timeouts(mut self, connect_timeout: Duration, timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.timeout = timeout;
        self
    }

    pub fn with_wg_tls(mut self, wg_tls: WgInternalTlsConfig) -> Self {
        self.wg_tls = Some(wg_tls);
        self
    }
}

/// Errors raised by `SafeHttpClient` SSRF and redirect enforcement.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SafeHttpError {
    #[error("blocked IP {ip} for profile {profile}")]
    BlockedIp { ip: IpAddr, profile: &'static str },

    #[error("blocked port {port} for profile {profile}")]
    BlockedPort { port: u16, profile: &'static str },

    #[error("invalid url: {0}")]
    InvalidUrl(String),

    #[error("unsupported scheme `{0}`")]
    UnsupportedScheme(String),

    #[error("too many redirects (max {max})")]
    TooManyRedirects { max: usize },

    #[error("tls configuration error: {0}")]
    TlsConfig(String),

    #[error("dns resolution error: {0}")]
    DnsResolution(String),

    #[error("http transport error: {0}")]
    Transport(String),

    #[error("response body exceeds maximum size ({max_bytes} bytes)")]
    ResponseTooLarge { max_bytes: usize },
}

const BLOCKED_IPV4_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
];

const BLOCKED_CORPORATE_IPV4_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
];

const BLOCKED_IPV6_CIDRS: &[&str] = &[
    "::/128",
    "::1/128",
    "::/96",
    "::ffff:0:0/96",
    "::ffff:0:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2001:10::/28",
    "2001:20::/28",
    "2001:db8::/32",
    "2002::/16",
    "5f00::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

const BLOCKED_CORPORATE_IPV6_CIDRS: &[&str] = &[
    "::/128",
    "::1/128",
    "::/96",
    "::ffff:0:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2001:10::/28",
    "2001:20::/28",
    "2001:db8::/32",
    "2002::/16",
    "5f00::/16",
    "fe80::/10",
    "ff00::/8",
];

fn parse_v4_nets(cidrs: &[&str]) -> Vec<Ipv4Net> {
    cidrs
        .iter()
        .map(|s| Ipv4Net::from_str(s).expect("valid static IPv4 CIDR"))
        .collect()
}

fn parse_v6_nets(cidrs: &[&str]) -> Vec<Ipv6Net> {
    cidrs
        .iter()
        .map(|s| Ipv6Net::from_str(s).expect("valid static IPv6 CIDR"))
        .collect()
}

fn blocked_ipv4_nets() -> &'static Vec<Ipv4Net> {
    static NETS: OnceLock<Vec<Ipv4Net>> = OnceLock::new();
    NETS.get_or_init(|| parse_v4_nets(BLOCKED_IPV4_CIDRS))
}

fn blocked_corporate_ipv4_nets() -> &'static Vec<Ipv4Net> {
    static NETS: OnceLock<Vec<Ipv4Net>> = OnceLock::new();
    NETS.get_or_init(|| parse_v4_nets(BLOCKED_CORPORATE_IPV4_CIDRS))
}

fn blocked_ipv6_nets() -> &'static Vec<Ipv6Net> {
    static NETS: OnceLock<Vec<Ipv6Net>> = OnceLock::new();
    NETS.get_or_init(|| parse_v6_nets(BLOCKED_IPV6_CIDRS))
}

fn blocked_corporate_ipv6_nets() -> &'static Vec<Ipv6Net> {
    static NETS: OnceLock<Vec<Ipv6Net>> = OnceLock::new();
    NETS.get_or_init(|| parse_v6_nets(BLOCKED_CORPORATE_IPV6_CIDRS))
}

fn is_rfc1918_or_ula(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn is_always_forbidden_for_corporate(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => blocked_corporate_ipv4_nets()
            .iter()
            .any(|n| n.contains(&v4)),
        IpAddr::V6(v6) => blocked_corporate_ipv6_nets()
            .iter()
            .any(|n| n.contains(&v6)),
    }
}

fn cgnat_net() -> Ipv4Net {
    Ipv4Net::from_str("100.64.0.0/10").expect("valid static CGNAT CIDR")
}

/// Validates a resolved IP and target port against the active `SafeHttpProfile`.
/// Rejects all IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) fail-closed across every profile.
pub fn validate_ip_for_profile(
    ip: IpAddr,
    port: u16,
    cfg: &SafeHttpConfig,
) -> Result<(), SafeHttpError> {
    let profile = cfg.profile.as_str();
    if let IpAddr::V6(v6) = ip
        && v6.to_ipv4_mapped().is_some()
    {
        return Err(SafeHttpError::BlockedIp { ip, profile });
    }
    let normalized = ip;

    match cfg.profile {
        SafeHttpProfile::PublicStrict => {
            let blocked = match ip {
                IpAddr::V4(v4) => blocked_ipv4_nets().iter().any(|n| n.contains(&v4)),
                IpAddr::V6(v6) => blocked_ipv6_nets().iter().any(|n| n.contains(&v6)),
            };
            if blocked {
                return Err(SafeHttpError::BlockedIp { ip, profile });
            }
            Ok(())
        }
        SafeHttpProfile::WgInternalPinned => match normalized {
            IpAddr::V4(v4) if cgnat_net().contains(&v4) => Ok(()),
            _ => Err(SafeHttpError::BlockedIp { ip, profile }),
        },
        SafeHttpProfile::LoopbackSearxng => {
            if port != 8888 {
                return Err(SafeHttpError::BlockedPort { port, profile });
            }
            if !normalized.is_loopback() {
                return Err(SafeHttpError::BlockedIp { ip, profile });
            }
            Ok(())
        }
        SafeHttpProfile::LoopbackQdrant => {
            if port != 6333 && port != 6334 {
                return Err(SafeHttpError::BlockedPort { port, profile });
            }
            if !normalized.is_loopback() {
                return Err(SafeHttpError::BlockedIp { ip, profile });
            }
            Ok(())
        }
        SafeHttpProfile::LanHa => {
            if port != cfg.ha_port {
                return Err(SafeHttpError::BlockedPort { port, profile });
            }
            if is_always_forbidden_for_corporate(normalized) || !is_rfc1918_or_ula(normalized) {
                return Err(SafeHttpError::BlockedIp { ip, profile });
            }
            Ok(())
        }
        SafeHttpProfile::CorporateIntranetAllowlist => {
            if is_always_forbidden_for_corporate(normalized) {
                return Err(SafeHttpError::BlockedIp { ip, profile });
            }
            let allowed = cfg
                .corporate_allowlist
                .iter()
                .any(|net| net.contains(&normalized));
            if !allowed {
                return Err(SafeHttpError::BlockedIp { ip, profile });
            }
            Ok(())
        }
    }
}

/// Validates URL scheme/port and the pre-connect pinned IP for the active profile.
/// Enforces HTTPS-only on `PublicStrict`, `WgInternalPinned`, and `CorporateIntranetAllowlist`.
pub fn validate_url_and_resolved_ip(
    target_url: &str,
    resolved_ip: IpAddr,
    cfg: &SafeHttpConfig,
) -> Result<(), SafeHttpError> {
    let url = Url::parse(target_url).map_err(|e| SafeHttpError::InvalidUrl(e.to_string()))?;
    let scheme = url.scheme();
    if cfg.profile.requires_https() {
        if scheme != "https" {
            return Err(SafeHttpError::UnsupportedScheme(scheme.to_owned()));
        }
    } else if scheme != "http" && scheme != "https" {
        return Err(SafeHttpError::UnsupportedScheme(scheme.to_owned()));
    }
    if !url.has_host() {
        return Err(SafeHttpError::InvalidUrl("missing host".to_owned()));
    }
    let port = url
        .port_or_known_default()
        .ok_or_else(|| SafeHttpError::InvalidUrl("unable to determine port".to_owned()))?;
    validate_ip_for_profile(resolved_ip, port, cfg)
}

fn is_same_origin(a: &Url, b: &Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.host_str()
            .zip(b.host_str())
            .is_some_and(|(ha, hb)| ha.eq_ignore_ascii_case(hb))
        && a.port_or_known_default() == b.port_or_known_default()
}

/// Re-validates a redirect hop target IP/port, blocks `https -> http` downgrades,
/// enforces `max_redirects <= 5`, and strips `Authorization`, `Proxy-Authorization`,
/// `Cookie`, `X-API-Key`, `X-Auth-Token`, and `X-Nuka-*` on cross-origin hops.
pub fn validate_redirect_hop(
    from_url: &str,
    to_url: &str,
    resolved_target_ip: IpAddr,
    hop_index: usize,
    cfg: &SafeHttpConfig,
    headers: &mut Vec<(String, String)>,
) -> Result<(), SafeHttpError> {
    let max = cfg.max_redirects.min(5);
    if hop_index > max {
        return Err(SafeHttpError::TooManyRedirects { max });
    }
    let from = Url::parse(from_url).map_err(|e| SafeHttpError::InvalidUrl(e.to_string()))?;
    let to = Url::parse(to_url).map_err(|e| SafeHttpError::InvalidUrl(e.to_string()))?;

    if from.scheme().eq_ignore_ascii_case("https") && !to.scheme().eq_ignore_ascii_case("https") {
        return Err(SafeHttpError::UnsupportedScheme(to.scheme().to_owned()));
    }

    validate_url_and_resolved_ip(to_url, resolved_target_ip, cfg)?;

    if !is_same_origin(&from, &to) {
        headers.retain(|(k, _)| !is_sensitive_cross_origin_header(k));
    }

    Ok(())
}

fn is_sensitive_cross_origin_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("x-api-key")
        || name.eq_ignore_ascii_case("x-auth-token")
        || name
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("x-nuka-"))
}

/// Reads a response body up to `max_bytes`, checking `Content-Length` upfront and streaming
/// chunks so unbounded or chunked responses cannot exhaust memory.
pub async fn read_bounded_bytes(
    mut resp: Response,
    max_bytes: usize,
) -> Result<Vec<u8>, SafeHttpError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(SafeHttpError::ResponseTooLarge { max_bytes });
    }
    let initial_cap = resp
        .content_length()
        .map(|l| {
            usize::try_from(l)
                .unwrap_or(max_bytes)
                .min(max_bytes)
                .min(64 * 1024)
        })
        .unwrap_or(0);
    let mut out = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| SafeHttpError::Transport(e.to_string()))?
    {
        if chunk.len() > max_bytes.saturating_sub(out.len()) {
            return Err(SafeHttpError::ResponseTooLarge { max_bytes });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Returns hardened default response/request security headers.
pub fn default_security_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        ("X-Content-Type-Options", "nosniff"),
        ("Cache-Control", "no-store"),
        ("Referrer-Policy", "no-referrer"),
        (
            "Strict-Transport-Security",
            "max-age=63072000; includeSubDomains",
        ),
    ]
}

async fn resolve_url_addrs(url: &Url) -> Result<(String, Vec<SocketAddr>), SafeHttpError> {
    let port = url
        .port_or_known_default()
        .ok_or_else(|| SafeHttpError::InvalidUrl("missing port".to_owned()))?;
    match url.host() {
        Some(Host::Ipv4(v4)) => Ok((v4.to_string(), vec![SocketAddr::new(IpAddr::V4(v4), port)])),
        Some(Host::Ipv6(v6)) => Ok((v6.to_string(), vec![SocketAddr::new(IpAddr::V6(v6), port)])),
        Some(Host::Domain(domain)) => {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain, port))
                .await
                .map_err(|e| SafeHttpError::DnsResolution(e.to_string()))?
                .collect();
            if addrs.is_empty() {
                return Err(SafeHttpError::DnsResolution(format!(
                    "no addresses returned for {domain}:{port}"
                )));
            }
            Ok((domain.to_owned(), addrs))
        }
        None => Err(SafeHttpError::InvalidUrl("missing host".to_owned())),
    }
}

/// Verifies that the peer's leaf server certificate is within its validity window
/// (evaluated strictly against `now: UnixTime`) and matches one of the configured
/// leaf SPKI SHA-256 pins in constant time. Intermediate and root certificates are ignored.
#[derive(Debug)]
struct PinnedSpkiServerVerifier {
    primary_spki_sha256: [u8; 32],
    backup_spki_sha256: Option<[u8; 32]>,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedSpkiServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let (rem, cert) = x509_parser::parse_x509_certificate(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if !rem.is_empty() {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::BadEncoding,
            ));
        }

        let now_secs = i128::from(now.as_secs());
        let not_before = i128::from(cert.validity().not_before.timestamp());
        let not_after = i128::from(cert.validity().not_after.timestamp());
        if now_secs < not_before {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::NotValidYet,
            ));
        }
        if now_secs > not_after {
            return Err(RustlsError::InvalidCertificate(CertificateError::Expired));
        }

        let spki_raw = cert.public_key().raw;
        let digest = ring::digest::digest(&ring::digest::SHA256, spki_raw);
        let mut actual_spki = [0u8; 32];
        actual_spki.copy_from_slice(digest.as_ref());

        let mut matched = actual_spki.ct_eq(&self.primary_spki_sha256);
        if let Some(ref backup) = self.backup_spki_sha256 {
            matched |= actual_spki.ct_eq(backup);
        }
        if !bool::from(matched) {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::PeerIncompatible(
            PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

#[derive(Debug)]
struct SingleClientCertResolver(Arc<CertifiedKey>);

impl ResolvesClientCert for SingleClientCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Runtime HTTP client enforcing explicit `ring` TLS provider, TLS 1.3-only SPKI pinning
/// and mTLS for `WgInternalPinned`, DNS IP pinning (with IPv6 literal handling), zero automatic
/// redirects, and single-resolution per-hop SSRF validation.
pub struct SafeHttpClient {
    config: SafeHttpConfig,
    tls_config: Arc<ClientConfig>,
}

impl SafeHttpClient {
    /// Builds a `SafeHttpClient` wired explicitly to `rustls::crypto::ring::default_provider()`
    /// (zero `aws-lc-*`).
    /// Enforces TLS 1.3-only, SPKI SHA-256 pinning, and mandatory mTLS client authentication
    /// on `WgInternalPinned`, failing closed on missing or invalid `wg_tls` configuration.
    pub fn new(config: SafeHttpConfig) -> Result<Self, SafeHttpError> {
        // Explicit `ring` crypto provider is mandatory in Nuka to prevent `aws-lc-*` linkage
        // clashes with SQLCipher's vendored OpenSSL 3.x.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        let tls_config = if config.profile == SafeHttpProfile::WgInternalPinned {
            let wg_tls = config.wg_tls.as_ref().ok_or_else(|| {
                SafeHttpError::TlsConfig(
                    "WgInternalPinned requires wg_tls (SPKI pins and mTLS client identity)"
                        .to_owned(),
                )
            })?;

            const ZERO_PIN: [u8; 32] = [0u8; 32];
            if bool::from(wg_tls.primary_spki_sha256.ct_eq(&ZERO_PIN)) {
                return Err(SafeHttpError::TlsConfig(
                    "primary_spki_sha256 must not be all zeros".to_owned(),
                ));
            }
            if let Some(ref backup) = wg_tls.backup_spki_sha256
                && bool::from(backup.ct_eq(&ZERO_PIN))
            {
                return Err(SafeHttpError::TlsConfig(
                    "backup_spki_sha256 must not be all zeros".to_owned(),
                ));
            }

            let cert_chain_der = &wg_tls.client_identity.cert_chain_der;
            if cert_chain_der.is_empty() {
                return Err(SafeHttpError::TlsConfig(
                    "client certificate chain must not be empty".to_owned(),
                ));
            }
            let mut cert_chain = Vec::with_capacity(cert_chain_der.len());
            for cert in cert_chain_der {
                if cert.is_empty() {
                    return Err(SafeHttpError::TlsConfig(
                        "client certificate chain contains an empty DER entry".to_owned(),
                    ));
                }
                let _ = compute_spki_sha256_from_der(cert)?;
                cert_chain.push(CertificateDer::from(cert.clone()));
            }

            let key_slice = wg_tls.client_identity.private_key_pkcs8_der.as_slice();
            if key_slice.is_empty() {
                return Err(SafeHttpError::TlsConfig(
                    "client PKCS#8 private key must not be empty".to_owned(),
                ));
            }
            // Load the PKCS#8 key once by value with zero extra copies or clones;
            // `rustls::crypto::ring::Ring::load_private_key` immediately wraps it in `Zeroizing`
            // so the temporary buffer is wiped on both success and error paths.
            let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_slice.to_vec()));
            let signing_key = provider
                .key_provider
                .load_private_key(private_key)
                .map_err(|e| {
                    SafeHttpError::TlsConfig(format!("invalid client private key: {e}"))
                })?;
            let certified_key = CertifiedKey::new(cert_chain, signing_key);
            certified_key.keys_match().map_err(|e| {
                SafeHttpError::TlsConfig(format!(
                    "client certificate and private key do not match: {e}"
                ))
            })?;

            let verifier = PinnedSpkiServerVerifier {
                primary_spki_sha256: wg_tls.primary_spki_sha256,
                backup_spki_sha256: wg_tls.backup_spki_sha256,
                supported_algs: provider.signature_verification_algorithms,
            };

            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| SafeHttpError::TlsConfig(e.to_string()))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_client_cert_resolver(Arc::new(SingleClientCertResolver(Arc::new(
                    certified_key,
                ))))
        } else {
            if config.wg_tls.is_some() {
                return Err(SafeHttpError::TlsConfig(
                    "wg_tls is only permitted for SafeHttpProfile::WgInternalPinned".to_owned(),
                ));
            }
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| SafeHttpError::TlsConfig(e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        };

        Ok(Self {
            config,
            tls_config: Arc::new(tls_config),
        })
    }

    /// Returns a `tokio_rustls::TlsConnector` backed by the same `ring`-pinned TLS config.
    pub fn tls_connector(&self) -> TlsConnector {
        TlsConnector::from(Arc::clone(&self.tls_config))
    }

    /// Returns the active SSRF isolation config.
    pub fn config(&self) -> &SafeHttpConfig {
        &self.config
    }

    /// Issues an HTTP(S) GET with single-lookup DNS pinning and manual per-hop redirect validation.
    pub async fn get_validated(
        &self,
        initial_url: &str,
        mut headers: Vec<(String, String)>,
    ) -> Result<Response, SafeHttpError> {
        let mut current =
            Url::parse(initial_url).map_err(|e| SafeHttpError::InvalidUrl(e.to_string()))?;
        let mut resolved = resolve_url_addrs(&current).await?;
        for addr in &resolved.1 {
            validate_url_and_resolved_ip(current.as_str(), addr.ip(), &self.config)?;
        }

        let max_hops = self.config.max_redirects.min(5);

        for hop in 0..=max_hops {
            let (ref host, ref addrs) = resolved;
            let client = Client::builder()
                .no_proxy()
                .connect_timeout(self.config.connect_timeout)
                .timeout(self.config.timeout)
                .use_preconfigured_tls(self.tls_config.as_ref().clone())
                .redirect(redirect::Policy::none())
                .resolve_to_addrs(host, addrs)
                .build()
                .map_err(|e| SafeHttpError::Transport(e.to_string()))?;

            let mut req = client.get(current.as_str());
            for (k, v) in default_security_headers() {
                req = req.header(k, v);
            }
            for (k, v) in &headers {
                let name = HeaderName::from_bytes(k.as_bytes())
                    .map_err(|e| SafeHttpError::InvalidUrl(e.to_string()))?;
                let val = HeaderValue::from_str(v)
                    .map_err(|e| SafeHttpError::InvalidUrl(e.to_string()))?;
                req = req.header(name, val);
            }

            let resp = req
                .send()
                .await
                .map_err(|e| SafeHttpError::Transport(e.to_string()))?;

            if resp.status().is_redirection()
                && let Some(loc) = resp.headers().get(reqwest::header::LOCATION)
            {
                let loc_str = loc
                    .to_str()
                    .map_err(|e| SafeHttpError::InvalidUrl(e.to_string()))?;
                let next_url = current
                    .join(loc_str)
                    .map_err(|e| SafeHttpError::InvalidUrl(e.to_string()))?;
                let next_resolved = resolve_url_addrs(&next_url).await?;
                let first_ip = next_resolved.1[0].ip();
                for addr in &next_resolved.1 {
                    validate_url_and_resolved_ip(next_url.as_str(), addr.ip(), &self.config)?;
                }
                validate_redirect_hop(
                    current.as_str(),
                    next_url.as_str(),
                    first_ip,
                    hop + 1,
                    &self.config,
                    &mut headers,
                )?;
                current = next_url;
                resolved = next_resolved;
                continue;
            }

            return Ok(resp);
        }

        Err(SafeHttpError::TooManyRedirects { max: max_hops })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_builds_with_explicit_ring_tls_and_connector() {
        let client =
            SafeHttpClient::new(SafeHttpConfig::for_profile(SafeHttpProfile::PublicStrict))
                .expect("ring tls client builds cleanly");
        assert_eq!(client.config().profile, SafeHttpProfile::PublicStrict);
        let _connector = client.tls_connector();

        let wg_err = SafeHttpClient::new(SafeHttpConfig::for_profile(
            SafeHttpProfile::WgInternalPinned,
        ));
        assert!(matches!(wg_err, Err(SafeHttpError::TlsConfig(_))));
    }

    #[test]
    fn enforces_https_only_on_strict_profiles_and_blocks_downgrade_redirects() {
        let public_ip = IpAddr::from_str("93.184.216.34").unwrap();
        let pub_cfg = SafeHttpConfig::for_profile(SafeHttpProfile::PublicStrict);
        assert!(matches!(
            validate_url_and_resolved_ip("http://example.com/", public_ip, &pub_cfg),
            Err(SafeHttpError::UnsupportedScheme(s)) if s == "http"
        ));

        let wg_ip = IpAddr::from_str("100.64.0.5").unwrap();
        let wg_cfg = SafeHttpConfig::for_profile(SafeHttpProfile::WgInternalPinned);
        assert!(validate_url_and_resolved_ip("https://wg.internal:8444/", wg_ip, &wg_cfg).is_ok());
        assert!(matches!(
            validate_url_and_resolved_ip("http://wg.internal:8444/", wg_ip, &wg_cfg),
            Err(SafeHttpError::UnsupportedScheme(s)) if s == "http"
        ));

        let mut corp_cfg = SafeHttpConfig::for_profile(SafeHttpProfile::CorporateIntranetAllowlist);
        corp_cfg
            .corporate_allowlist
            .push(IpNet::from_str("10.20.0.0/16").unwrap());
        let corp_ip = IpAddr::from_str("10.20.1.5").unwrap();
        assert!(validate_url_and_resolved_ip("https://corp.internal/", corp_ip, &corp_cfg).is_ok());
        assert!(matches!(
            validate_url_and_resolved_ip("http://corp.internal/", corp_ip, &corp_cfg),
            Err(SafeHttpError::UnsupportedScheme(s)) if s == "http"
        ));

        // Loopback/LAN still allow http, but https -> http downgrade redirect is forbidden
        let ha_cfg = SafeHttpConfig::for_profile(SafeHttpProfile::LanHa);
        let ha_ip = IpAddr::from_str("192.168.1.50").unwrap();
        assert!(validate_url_and_resolved_ip("http://192.168.1.50:8123/", ha_ip, &ha_cfg).is_ok());
        let mut headers = Vec::new();
        assert!(matches!(
            validate_redirect_hop(
                "https://192.168.1.50:8123/a",
                "http://192.168.1.50:8123/b",
                ha_ip,
                1,
                &ha_cfg,
                &mut headers
            ),
            Err(SafeHttpError::UnsupportedScheme(s)) if s == "http"
        ));
    }

    #[test]
    fn corporate_allowlist_blocks_transition_and_reserved_even_when_allowlisted() {
        let mut corp = SafeHttpConfig::for_profile(SafeHttpProfile::CorporateIntranetAllowlist);
        for net in [
            "64:ff9b::/96",
            "2001:db8::/32",
            "2002::/16",
            "100.64.0.0/10",
            "169.254.0.0/16",
            "127.0.0.0/8",
            "0.0.0.0/8",
            "198.18.0.0/15",
            "fe80::/10",
            "ff00::/8",
        ] {
            corp.corporate_allowlist.push(IpNet::from_str(net).unwrap());
        }
        for bad_ip in [
            "64:ff9b::1.2.3.4",
            "2001:db8::1",
            "2002:0a00:0001::1",
            "100.64.0.10",
            "169.254.169.254",
            "127.0.0.1",
            "0.0.0.1",
            "198.18.0.1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(
                validate_ip_for_profile(IpAddr::from_str(bad_ip).unwrap(), 443, &corp).is_err(),
                "CorporateIntranetAllowlist must block {bad_ip} even if operator allowlisted it"
            );
        }
    }

    #[test]
    fn resolve_url_addrs_handles_ipv6_literals_without_brackets() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let url = Url::parse("http://[::1]:8888/search").unwrap();
        let (host, addrs) = rt.block_on(resolve_url_addrs(&url)).unwrap();
        assert_eq!(host, "::1");
        assert_eq!(
            addrs,
            vec![SocketAddr::new(IpAddr::from_str("::1").unwrap(), 8888)]
        );
    }

    #[test]
    fn rejects_unsupported_schemes_and_malformed_urls() {
        let cfg = SafeHttpConfig::for_profile(SafeHttpProfile::PublicStrict);
        let public_ip = IpAddr::from_str("93.184.216.34").unwrap();
        assert!(matches!(
            validate_url_and_resolved_ip("file:///etc/passwd", public_ip, &cfg),
            Err(SafeHttpError::UnsupportedScheme(_))
        ));
        assert!(matches!(
            validate_url_and_resolved_ip("not a url", public_ip, &cfg),
            Err(SafeHttpError::InvalidUrl(_))
        ));
    }

    #[test]
    fn same_origin_redirect_preserves_auth_and_profile_names() {
        assert_eq!(SafeHttpProfile::LanHa.as_str(), "lan_ha");
        assert_eq!(
            SafeHttpProfile::LoopbackSearxng.as_str(),
            "loopback_searxng"
        );
        assert_eq!(SafeHttpProfile::LoopbackQdrant.as_str(), "loopback_qdrant");
        assert_eq!(
            SafeHttpProfile::WgInternalPinned.as_str(),
            "wg_internal_pinned"
        );
        assert_eq!(
            SafeHttpProfile::CorporateIntranetAllowlist.as_str(),
            "corporate_intranet_allowlist"
        );
        assert_eq!(SafeHttpProfile::PublicStrict.as_str(), "public_strict");

        let cfg = SafeHttpConfig::for_profile(SafeHttpProfile::PublicStrict);
        let mut headers = vec![("Authorization".to_owned(), "Bearer tok".to_owned())];
        validate_redirect_hop(
            "https://example.com/1",
            "https://example.com/2",
            IpAddr::from_str("93.184.216.34").unwrap(),
            1,
            &cfg,
            &mut headers,
        )
        .unwrap();
        assert_eq!(headers.len(), 1);
    }

    #[test]
    fn rejects_ipv4_mapped_for_all_profiles() {
        let wg = SafeHttpConfig::for_profile(SafeHttpProfile::WgInternalPinned);
        assert!(matches!(
            validate_ip_for_profile(IpAddr::from_str("::ffff:100.64.0.5").unwrap(), 8444, &wg),
            Err(SafeHttpError::BlockedIp { .. })
        ));
        let ha = SafeHttpConfig::for_profile(SafeHttpProfile::LanHa);
        assert!(matches!(
            validate_ip_for_profile(
                IpAddr::from_str("::ffff:169.254.169.254").unwrap(),
                8123,
                &ha
            ),
            Err(SafeHttpError::BlockedIp { .. })
        ));
        assert!(matches!(
            validate_ip_for_profile(IpAddr::from_str("::ffff:192.168.1.50").unwrap(), 8123, &ha),
            Err(SafeHttpError::BlockedIp { .. })
        ));
        let sx = SafeHttpConfig::for_profile(SafeHttpProfile::LoopbackSearxng);
        assert!(matches!(
            validate_ip_for_profile(IpAddr::from_str("::ffff:127.0.0.1").unwrap(), 8888, &sx),
            Err(SafeHttpError::BlockedIp { .. })
        ));
    }
}
