//! HTTP API v1 router module for `nuka-server`.

pub mod audit;

pub use audit::{AuditHttpState, build_audit_router};
