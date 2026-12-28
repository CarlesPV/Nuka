#![deny(unsafe_code)]

//! Dual MCP adapter (ADR-010): Class A `stdio_sandboxed` + Class B `streamable_http_broker`.
//! `rmcp` integration pending empirical TLS provider check in F1B.

pub const ADAPTER_NAME: &str = "nuka-adapters-mcp";
