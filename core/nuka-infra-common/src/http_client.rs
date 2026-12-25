//! `SafeHttpClient` SSRF isolation profiles (F0 contract scaffold).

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
}
