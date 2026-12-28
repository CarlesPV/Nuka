#![deny(unsafe_code)]

//! Shared infrastructure for Nuka v5.4.0.
//! `default = []`; 5 orthogonal features: `crypto`, `http-client`, `c2pa`, `ota`, `otel`.

#[cfg(feature = "crypto")]
pub mod crypto;

#[cfg(feature = "crypto")]
pub mod system_clock;

#[cfg(feature = "http-client")]
pub mod http_client;
