#![cfg(feature = "http-client")]
//! Gate 1 (TDD Red) test suite for `SafeHttpClient` SSRF isolation (`feature = "http-client"`).
//! Pure zero-network unit and property tests across all 6 egress profiles.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ipnet::IpNet;
use nuka_infra_common::http_client::{
    SafeHttpConfig, SafeHttpProfile, default_security_headers, validate_ip_for_profile,
    validate_redirect_hop, validate_url_and_resolved_ip,
};
use proptest::prelude::*;

const BLOCKED_PUBLIC_STRICT_IPS: &[&str] = &[
    // IPv4 private/reserved/transition
    "0.0.0.1",
    "10.0.0.1",
    "100.64.0.1",
    "100.127.255.254",
    "127.0.0.1",
    "169.254.169.254",
    "172.16.0.1",
    "192.0.0.1",
    "192.0.2.1",
    "192.168.1.10",
    "198.18.0.1",
    "198.51.100.1",
    "203.0.113.1",
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
    // IPv6 unspecified/loopback/mapped/transition/ULA/link-local/multicast
    "::",
    "::1",
    "::1.2.3.4",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "::ffff:100.64.0.1",
    "::ffff:0:1.2.3.4",
    "64:ff9b::1.2.3.4",
    "64:ff9b:1::1",
    "100::1",
    "2001::1",
    "2001:10::1",
    "2001:20::1",
    "2001:db8::1",
    "2002:0a00:0001::1",
    "5f00::1",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1",
    "ff02::1",
];

#[test]
fn public_strict_blocks_all_private_reserved_transition_and_cgnat() {
    let cfg = SafeHttpConfig::for_profile(SafeHttpProfile::PublicStrict);
    for ip_str in BLOCKED_PUBLIC_STRICT_IPS {
        let ip = IpAddr::from_str(ip_str).expect("valid ip literal");
        assert!(
            validate_ip_for_profile(ip, 443, &cfg).is_err(),
            "PublicStrict must block {ip}"
        );
    }

    assert!(validate_ip_for_profile(IpAddr::from_str("93.184.216.34").unwrap(), 443, &cfg).is_ok());
    assert!(
        validate_ip_for_profile(IpAddr::from_str("2606:2800:220:1::1").unwrap(), 443, &cfg).is_ok()
    );
    assert!(
        validate_url_and_resolved_ip(
            "https://example.com/path",
            IpAddr::from_str("93.184.216.34").unwrap(),
            &cfg
        )
        .is_ok()
    );
}

#[test]
fn cgnat_100_64_is_exclusive_to_wg_internal_pinned() {
    let cgnat = IpAddr::from_str("100.64.0.10").unwrap();
    let wg = SafeHttpConfig::for_profile(SafeHttpProfile::WgInternalPinned);
    assert!(validate_ip_for_profile(cgnat, 8444, &wg).is_ok());
    assert!(validate_ip_for_profile(IpAddr::from_str("93.184.216.34").unwrap(), 443, &wg).is_err());

    let pub_cfg = SafeHttpConfig::for_profile(SafeHttpProfile::PublicStrict);
    let ha_cfg = SafeHttpConfig::for_profile(SafeHttpProfile::LanHa);
    let mut corp_cfg = SafeHttpConfig::for_profile(SafeHttpProfile::CorporateIntranetAllowlist);
    corp_cfg
        .corporate_allowlist
        .push(IpNet::from_str("10.20.0.0/16").unwrap());

    assert!(validate_ip_for_profile(cgnat, 443, &pub_cfg).is_err());
    assert!(validate_ip_for_profile(cgnat, 8123, &ha_cfg).is_err());
    assert!(validate_ip_for_profile(cgnat, 443, &corp_cfg).is_err());
}

#[test]
fn loopback_profiles_pin_exact_ports() {
    let searx = SafeHttpConfig::for_profile(SafeHttpProfile::LoopbackSearxng);
    assert!(validate_ip_for_profile(IpAddr::V4(Ipv4Addr::LOCALHOST), 8888, &searx).is_ok());
    assert!(validate_ip_for_profile(IpAddr::V6(Ipv6Addr::LOCALHOST), 8888, &searx).is_ok());
    assert!(validate_ip_for_profile(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080, &searx).is_err());
    assert!(validate_ip_for_profile(IpAddr::from_str("10.0.0.1").unwrap(), 8888, &searx).is_err());

    let qdrant = SafeHttpConfig::for_profile(SafeHttpProfile::LoopbackQdrant);
    assert!(validate_ip_for_profile(IpAddr::V4(Ipv4Addr::LOCALHOST), 6333, &qdrant).is_ok());
    assert!(validate_ip_for_profile(IpAddr::V4(Ipv4Addr::LOCALHOST), 6334, &qdrant).is_ok());
    assert!(validate_ip_for_profile(IpAddr::V6(Ipv6Addr::LOCALHOST), 6333, &qdrant).is_ok());
    assert!(validate_ip_for_profile(IpAddr::V6(Ipv6Addr::LOCALHOST), 6334, &qdrant).is_ok());
    assert!(validate_ip_for_profile(IpAddr::V4(Ipv4Addr::LOCALHOST), 8888, &qdrant).is_err());
    assert!(
        validate_ip_for_profile(IpAddr::from_str("192.168.1.5").unwrap(), 6333, &qdrant).is_err()
    );
}

#[test]
fn lan_ha_and_corporate_allowlist_profiles() {
    let ha = SafeHttpConfig::for_profile(SafeHttpProfile::LanHa);
    assert!(validate_ip_for_profile(IpAddr::from_str("192.168.1.50").unwrap(), 8123, &ha).is_ok());
    assert!(validate_ip_for_profile(IpAddr::from_str("10.0.0.5").unwrap(), 8123, &ha).is_ok());
    assert!(
        validate_ip_for_profile(IpAddr::from_str("169.254.169.254").unwrap(), 8123, &ha).is_err()
    );
    assert!(validate_ip_for_profile(IpAddr::from_str("127.0.0.1").unwrap(), 8123, &ha).is_err());
    assert!(
        validate_ip_for_profile(IpAddr::from_str("93.184.216.34").unwrap(), 8123, &ha).is_err()
    );
    assert!(validate_ip_for_profile(IpAddr::from_str("192.168.1.50").unwrap(), 443, &ha).is_err());

    let mut corp = SafeHttpConfig::for_profile(SafeHttpProfile::CorporateIntranetAllowlist);
    corp.corporate_allowlist
        .push(IpNet::from_str("10.20.0.0/16").unwrap());
    assert!(validate_ip_for_profile(IpAddr::from_str("10.20.1.5").unwrap(), 443, &corp).is_ok());
    assert!(validate_ip_for_profile(IpAddr::from_str("10.21.1.5").unwrap(), 443, &corp).is_err());
    assert!(validate_ip_for_profile(IpAddr::from_str("169.254.1.1").unwrap(), 443, &corp).is_err());
    assert!(validate_ip_for_profile(IpAddr::from_str("127.0.0.1").unwrap(), 443, &corp).is_err());
}

#[test]
fn redirect_revalidates_hops_strips_credentials_and_sets_headers() {
    let cfg = SafeHttpConfig::for_profile(SafeHttpProfile::PublicStrict);
    let mut headers = vec![
        ("Authorization".to_owned(), "Bearer test".to_owned()),
        ("Proxy-Authorization".to_owned(), "Basic test".to_owned()),
        ("Cookie".to_owned(), "sid=abc".to_owned()),
        ("Accept".to_owned(), "application/json".to_owned()),
    ];

    assert!(
        validate_redirect_hop(
            "https://a.example/1",
            "https://b.example/2",
            IpAddr::from_str("93.184.216.34").unwrap(),
            1,
            &cfg,
            &mut headers
        )
        .is_ok()
    );
    assert!(
        headers
            .iter()
            .all(|(k, _)| !k.eq_ignore_ascii_case("Authorization"))
    );
    assert!(
        headers
            .iter()
            .all(|(k, _)| !k.eq_ignore_ascii_case("Proxy-Authorization"))
    );
    assert!(
        headers
            .iter()
            .all(|(k, _)| !k.eq_ignore_ascii_case("Cookie"))
    );
    assert!(
        headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Accept"))
    );

    for bad_ip in ["127.0.0.1", "169.254.169.254", "10.0.0.1"] {
        assert!(
            validate_redirect_hop(
                "https://a.example/1",
                "https://evil.example/2",
                IpAddr::from_str(bad_ip).unwrap(),
                1,
                &cfg,
                &mut headers
            )
            .is_err()
        );
    }

    // Max redirects <= 5
    assert!(
        validate_redirect_hop(
            "https://a.example/1",
            "https://a.example/2",
            IpAddr::from_str("93.184.216.34").unwrap(),
            6,
            &cfg,
            &mut headers
        )
        .is_err()
    );

    let defaults = default_security_headers();
    assert!(defaults.contains(&("X-Content-Type-Options", "nosniff")));
    assert!(defaults.contains(&("Cache-Control", "no-store")));
    assert!(defaults.contains(&("Referrer-Policy", "no-referrer")));
}

proptest! {
    #[test]
    fn public_strict_blocks_all_rfc1918_10_x_x_x(b in 0u8..=255, c in 0u8..=255, d in 0u8..=255) {
        let cfg = SafeHttpConfig::for_profile(SafeHttpProfile::PublicStrict);
        let ip = IpAddr::V4(Ipv4Addr::new(10, b, c, d));
        prop_assert!(validate_ip_for_profile(ip, 443, &cfg).is_err());
    }
}
