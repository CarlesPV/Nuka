#![deny(unsafe_code)]

//! Nuka v5.4.0 backend server library and unified `nuka-server admin` operations.
//! Zero `ort`, zero `aws-lc-*`, zero direct wall-clock calls, zero raw SQL.

#[cfg(all(not(debug_assertions), feature = "eval-harness"))]
compile_error!("eval-harness is forbidden in release builds");

pub mod admin;
pub mod cli;
pub mod error;
pub mod http;
pub mod openapi;
pub mod seed;

pub use error::ServerError;

/// Returns the pack IDs compiled into the current SKU feature configuration.
pub fn active_packs() -> Vec<&'static str> {
    let mut packs = Vec::new();
    #[cfg(any(
        feature = "sku-personal",
        feature = "sku-b2b-f40",
        feature = "sku-b2c-f4x"
    ))]
    {
        packs.push(pack_personal::PACK_ID);
        packs.push(pack_search::PACK_ID);
    }
    #[cfg(any(feature = "sku-personal", feature = "sku-b2c-f4x"))]
    packs.push(pack_domotics::PACK_ID);
    #[cfg(feature = "sku-b2b-f40")]
    packs.push(pack_corporate::PACK_ID);
    packs
}

/// Returns the canonical SKU label compiled into this binary.
pub const fn compiled_sku() -> &'static str {
    #[cfg(feature = "sku-b2b-f40")]
    {
        "sku-b2b-f40"
    }
    #[cfg(all(feature = "sku-b2c-f4x", not(feature = "sku-b2b-f40")))]
    {
        "sku-b2c-f4x"
    }
    #[cfg(all(
        feature = "sku-personal",
        not(feature = "sku-b2b-f40"),
        not(feature = "sku-b2c-f4x")
    ))]
    {
        "sku-personal"
    }
    #[cfg(not(any(
        feature = "sku-personal",
        feature = "sku-b2b-f40",
        feature = "sku-b2c-f4x"
    )))]
    {
        "none"
    }
}
