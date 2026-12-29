//! AI inference, audio decoding (`symphonia =0.6.1` + `rubato`), and UDS IPC adapters.
//! Zero `ort`. Zero `aws-lc-*`.

#![deny(unsafe_code)]

pub mod api_key;
pub mod error;
pub mod llama_client;
pub mod models_lock;
pub mod preset_config;

pub use llama_client::{LlamaRouterClient, LlamaRouterConfig, SyncLlamaProvider};

pub const ADAPTER_NAME: &str = "nuka-adapters-ai";
