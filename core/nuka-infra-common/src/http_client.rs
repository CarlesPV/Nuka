//! `SafeHttpClient` SSRF isolation profiles, IP pinning validation, redirect hop guard,
//! cross-origin credential stripping, and hardened default security headers.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use reqwest::header::{HeaderName, HeaderValue};
use reqwest::{Client, Response, redirect};
use rustls::{ClientConfig, RootCertStore};
use thiserror::Error;
use tokio_rustls::TlsConnector;
use url::{Host, Url};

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

/// Configuration for profile-scoped SSRF validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeHttpConfig {
    pub profile: SafeHttpProfile,
    pub ha_port: u16,
    pub corporate_allowlist: Vec<IpNet>,
    pub max_redirects: usize,
}

impl SafeHttpConfig {
    pub fn for_profile(profile: SafeHttpProfile) -> Self {
        Self {
            profile,
            ha_port: 8123,
            corporate_allowlist: Vec::new(),
            max_redirects: 5,
        }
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

fn cgnat_net() -> Ipv4Net {
    Ipv4Net::from_str("100.64.0.0/10").expect("valid static CGNAT CIDR")
}

fn unmap_ipv4_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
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

/// Validates a resolved IP and target port against the active `SafeHttpProfile`.
pub fn validate_ip_for_profile(
    ip: IpAddr,
    port: u16,
    cfg: &SafeHttpConfig,
) -> Result<(), SafeHttpError> {
    let profile = cfg.profile.as_str();
    let normalized = unmap_ipv4_mapped(ip);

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
/// and `Cookie` on cross-origin hops.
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
        headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("Authorization")
                && !k.eq_ignore_ascii_case("Proxy-Authorization")
                && !k.eq_ignore_ascii_case("Cookie")
        });
    }

    Ok(())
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

/// Runtime HTTP client enforcing explicit `ring` TLS provider, TLS 1.3-only for
/// `WgInternalPinned`, DNS IP pinning (with IPv6 literal handling), zero automatic
/// redirects, and single-resolution per-hop SSRF validation.
pub struct SafeHttpClient {
    config: SafeHttpConfig,
    tls_config: Arc<ClientConfig>,
}

impl SafeHttpClient {
    /// Builds a `SafeHttpClient` wired explicitly to `rustls::crypto::ring::default_provider()`
    /// and `webpki_roots::TLS_SERVER_ROOTS` (zero `aws-lc-*`).
    /// Enforces TLS 1.3-only on `WgInternalPinned`.
    pub fn new(config: SafeHttpConfig) -> Result<Self, SafeHttpError> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        // Explicit `ring` crypto provider is mandatory in Nuka to prevent `aws-lc-*` linkage
        // clashes with SQLCipher's vendored OpenSSL 3.x.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = if config.profile == SafeHttpProfile::WgInternalPinned {
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
        } else {
            ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions()
        };
        let tls_config = builder
            .map_err(|e| SafeHttpError::TlsConfig(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();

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

        let wg_client = SafeHttpClient::new(SafeHttpConfig::for_profile(
            SafeHttpProfile::WgInternalPinned,
        ))
        .expect("wg tls 1.3 client builds cleanly");
        assert_eq!(
            wg_client.config().profile,
            SafeHttpProfile::WgInternalPinned
        );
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
    fn unmaps_ipv4_mapped_for_non_public_profiles() {
        let wg = SafeHttpConfig::for_profile(SafeHttpProfile::WgInternalPinned);
        assert!(
            validate_ip_for_profile(IpAddr::from_str("::ffff:100.64.0.5").unwrap(), 8444, &wg)
                .is_ok()
        );
        let ha = SafeHttpConfig::for_profile(SafeHttpProfile::LanHa);
        assert!(
            validate_ip_for_profile(
                IpAddr::from_str("::ffff:169.254.169.254").unwrap(),
                8123,
                &ha
            )
            .is_err()
        );
    }
}
