//! AI inference, audio decoding (`symphonia =0.6.1` + `rubato`), and UDS IPC adapters.
//! Zero `ort`. Zero `aws-lc-*`.

#![deny(unsafe_code)]

pub mod api_key;
pub mod error;
pub mod llama_client;
pub mod models_lock;
pub mod preset_config;
pub mod rag_worker_client;
pub mod sandbox;

pub use llama_client::{LlamaRouterClient, LlamaRouterConfig, SyncLlamaProvider};
pub use rag_worker_client::{RagWorkerHealth, RagWorkerUdsClient, RagWorkerUdsConfig};
pub use sandbox::{
    LinuxBwrapSandboxRunner, SandboxExecutableSpec, SandboxProfile, SandboxResourceLimits,
    SeccompArch, SeccompMode, compile_seccomp_bpf,
};

pub const ADAPTER_NAME: &str = "nuka-adapters-ai";
