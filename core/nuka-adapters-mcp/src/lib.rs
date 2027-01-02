#![deny(unsafe_code)]

//! Dual MCP adapter (ADR-010): Class A `stdio_sandboxed` + deferred Class B
//! `streamable_http_broker` (F2). Zero `unsafe`, zero wall-clock calls.

pub mod client;
pub mod ics_parser;
pub mod pinning;
pub mod protocol;

pub const ADAPTER_NAME: &str = "nuka-adapters-mcp";
