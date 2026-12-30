//! HTTP API v1 router module for `nuka-server`.

pub mod audit;
pub mod auth;
pub mod chat;
#[cfg(feature = "eval-harness")]
pub mod eval_harness;
pub mod health;
pub mod l3;
pub mod metrics;
pub mod rag;
pub mod ws;

pub use audit::{AuditHttpState, build_audit_router};
pub use auth::{PairingBootstrapBundle, PairingQrPayload, RevocationNotice};
pub use health::{
    HealthzResponse, ReadyzResponse, build_server_router, serve_loopback, validate_loopback_bind,
};
pub use l3::{
    DevicePushEndpointRequest, L3WsNotice, MAX_CONCURRENT_PUSH_TASKS, MAX_PUSH_ENDPOINTS_PER_USER,
    enqueue_l3_action_and_notify, enqueue_l3_action_and_notify_async,
};
pub use metrics::MetricsRegistry;
