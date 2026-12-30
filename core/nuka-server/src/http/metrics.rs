//! Loopback OpenMetrics 1.0.0 exposition (`GET /metrics`) with strict bounded cardinality,
//! closed label allowlists, zero PII/tenant leakage, and zero `unwrap()`/`expect()`.
//! Exposes all 14 mandatory metric families from `docs/04_Ingenieria_Seguridad_y_QA.md` section 6.2.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderValue, Request, Response, StatusCode, header};
use axum::middleware::Next;
use nuka_adapters_sqlcipher::admin_ops::{StorageMetricsSnapshot, collect_storage_metrics};

use crate::http::audit::{AuditHttpState, attach_hardened_headers, problem_response};

const OPENMETRICS_CONTENT_TYPE: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

const ALLOWED_WORKERS: &[&str] = &[
    "nuka-server",
    "rag_ner_worker_py",
    "doc_ingest_worker_py",
    "media_batch_worker_py",
    "nuka-tts-worker",
];

const ALLOWED_ROUTES: &[&str] = &[
    "/healthz",
    "/readyz",
    "/metrics",
    "/api/v1/capabilities",
    "/api/v1/conversations",
    "/api/v1/conversations/{id}/messages",
    "/api/v1/conversations/{id}/fork-clean",
    "/api/v1/conversations/{id}/cancel",
    "/api/v1/memories",
    "/api/v1/rules",
    "/api/v1/reports/ai-abuse",
    "/api/v1/rag/documents",
    "/api/v1/rag/documents/{id}",
    "/api/v1/rag/search",
    "/api/v1/devices/pair",
    "/api/v1/devices/{id}/confirm-sas",
    "/api/v1/devices/{id}/rotate-key",
    "/api/v1/devices",
    "/api/v1/devices/{id}/revoke",
    "/api/v1/auth/refresh",
    "/api/v1/ws/ticket",
    "/api/v1/ws",
    "/api/v1/audit/epochs",
    "/api/v1/audit/dr-challenge",
    "/api/v1/audit/dr-ack",
    "/unmatched",
];

const LATENCY_BUCKETS: &[f64] = &[0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0];

#[derive(Clone, Copy)]
struct MatchedRouteLabel(&'static str);

struct HistogramState {
    buckets: [u64; LATENCY_BUCKETS.len()],
    count: u64,
    sum: f64,
}

impl HistogramState {
    const fn new() -> Self {
        Self {
            buckets: [0; LATENCY_BUCKETS.len()],
            count: 0,
            sum: 0.0,
        }
    }

    fn observe(&mut self, secs: f64) {
        if !secs.is_finite() || secs < 0.0 {
            return;
        }
        let clean = if secs == 0.0 { 0.0 } else { secs };
        for (idx, upper) in LATENCY_BUCKETS.iter().enumerate() {
            if clean <= *upper {
                self.buckets[idx] = self.buckets[idx].saturating_add(1);
            }
        }
        self.count = self.count.saturating_add(1);
        self.sum += clean;
    }

    fn render(&self, out: &mut String, name: &str, help: &str) {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} histogram");
        for (idx, upper) in LATENCY_BUCKETS.iter().enumerate() {
            let _ = writeln!(out, "{name}_bucket{{le=\"{upper}\"}} {}", self.buckets[idx]);
        }
        let _ = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {}", self.count);
        let sum_val = if self.sum.is_finite() && self.sum > 0.0 {
            self.sum
        } else {
            0.0
        };
        let _ = writeln!(out, "{name}_sum {sum_val}");
        let _ = writeln!(out, "{name}_count {}", self.count);
    }
}

struct MetricsInner {
    http_requests: BTreeMap<(&'static str, u16), u64>,
    llm_inference_duration_seconds: HistogramState,
    llm_ttft_seconds: HistogramState,
    llm_tokens_total: u64,
    worker_rss_bytes: BTreeMap<&'static str, u64>,
    gpu_vram_used_bytes: u64,
    gpu_gateway_circuit_state: u64,
    ram_available_bytes: Option<u64>,
    crl_age_seconds: u64,
    backup_last_success_timestamp_seconds: u64,
}

impl MetricsInner {
    fn new() -> Self {
        Self {
            http_requests: BTreeMap::new(),
            llm_inference_duration_seconds: HistogramState::new(),
            llm_ttft_seconds: HistogramState::new(),
            llm_tokens_total: 0,
            worker_rss_bytes: BTreeMap::new(),
            gpu_vram_used_bytes: 0,
            gpu_gateway_circuit_state: 0,
            ram_available_bytes: None,
            crl_age_seconds: 0,
            backup_last_success_timestamp_seconds: 0,
        }
    }
}

/// Thread-safe, bounded-cardinality registry for OpenMetrics 1.0.0 telemetry.
pub struct MetricsRegistry {
    inner: Mutex<MetricsInner>,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MetricsInner::new()),
        }
    }

    fn normalize_route(route: &str) -> &'static str {
        for allowed in ALLOWED_ROUTES {
            if *allowed == route {
                return allowed;
            }
        }
        "/unmatched"
    }

    fn normalize_worker(worker: &str) -> Option<&'static str> {
        ALLOWED_WORKERS.iter().copied().find(|w| *w == worker)
    }

    pub fn record_http_request(&self, route: &str, status: u16) {
        if !(100..=599).contains(&status) {
            return;
        }
        let norm_route = Self::normalize_route(route);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.http_requests.entry((norm_route, status)).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    pub fn observe_llm_inference_duration_seconds(&self, secs: f64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.llm_inference_duration_seconds.observe(secs);
    }

    pub fn observe_llm_ttft_seconds(&self, secs: f64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.llm_ttft_seconds.observe(secs);
    }

    pub fn add_llm_tokens(&self, count: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.llm_tokens_total = guard.llm_tokens_total.saturating_add(count);
    }

    /// Sets RSS bytes for an allowlisted worker label. Unknown labels are silently dropped.
    pub fn set_worker_rss_bytes(&self, worker: &str, bytes: u64) {
        let Some(norm_worker) = Self::normalize_worker(worker) else {
            return;
        };
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.worker_rss_bytes.insert(norm_worker, bytes);
    }

    pub fn set_gpu_vram_used_bytes(&self, bytes: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.gpu_vram_used_bytes = bytes;
    }

    /// Sets GPU gateway circuit breaker state clamped to `0..=2`
    /// (`0 = closed`, `1 = half_open`, `2 = open`).
    pub fn set_gpu_gateway_circuit_state(&self, state: u64) {
        let clamped = state.min(2);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.gpu_gateway_circuit_state = clamped;
    }

    pub fn set_ram_available_bytes(&self, bytes: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.ram_available_bytes = Some(bytes);
    }

    pub fn set_crl_age_seconds(&self, secs: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.crl_age_seconds = secs;
    }

    pub fn set_backup_last_success_timestamp_seconds(&self, ts_secs: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.backup_last_success_timestamp_seconds = ts_secs;
    }

    /// Renders deterministic OpenMetrics 1.0.0 text combining in-memory telemetry and a live
    /// storage snapshot. Never emits tenant IDs, raw URIs, or non-finite floats.
    pub fn render_openmetrics(&self, storage: &StorageMetricsSnapshot) -> String {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = String::with_capacity(2048);

        out.push_str("# HELP nuka_http_requests Total number of HTTP requests processed.\n");
        out.push_str("# TYPE nuka_http_requests counter\n");
        for ((route, status), count) in &guard.http_requests {
            let _ = writeln!(
                out,
                "nuka_http_requests_total{{route=\"{route}\",status=\"{status}\"}} {count}"
            );
        }

        guard.llm_inference_duration_seconds.render(
            &mut out,
            "nuka_llm_inference_duration_seconds",
            "Duration of local LLM generation requests in seconds.",
        );
        guard.llm_ttft_seconds.render(
            &mut out,
            "nuka_llm_ttft_seconds",
            "LLM time to first token in seconds.",
        );

        out.push_str("# HELP nuka_llm_tokens Total number of LLM tokens generated.\n");
        out.push_str("# TYPE nuka_llm_tokens counter\n");
        let _ = writeln!(out, "nuka_llm_tokens_total {}", guard.llm_tokens_total);

        out.push_str(
            "# HELP nuka_sqlcipher_queue_depth Number of queued writes in SQLCipher writer actor.\n",
        );
        out.push_str("# TYPE nuka_sqlcipher_queue_depth gauge\n");
        let _ = writeln!(
            out,
            "nuka_sqlcipher_queue_depth {}",
            storage.sqlcipher_queue_depth
        );

        out.push_str(
            "# HELP nuka_l3_queue_depth Pending and historical L3 HITL queue items by status.\n",
        );
        out.push_str("# TYPE nuka_l3_queue_depth gauge\n");
        for (status, count) in &storage.l3_queue_depth {
            let _ = writeln!(out, "nuka_l3_queue_depth{{status=\"{status}\"}} {count}");
        }

        out.push_str("# HELP nuka_async_jobs_depth Async jobs across vault and ephemeral queues by status.\n");
        out.push_str("# TYPE nuka_async_jobs_depth gauge\n");
        for (status, count) in &storage.async_jobs_depth {
            let _ = writeln!(out, "nuka_async_jobs_depth{{status=\"{status}\"}} {count}");
        }

        out.push_str("# HELP nuka_worker_rss_bytes Resident set size in bytes per worker.\n");
        out.push_str("# TYPE nuka_worker_rss_bytes gauge\n");
        let server_rss = guard
            .worker_rss_bytes
            .get("nuka-server")
            .copied()
            .unwrap_or_else(read_proc_self_vmrss_bytes);
        let _ = writeln!(
            out,
            "nuka_worker_rss_bytes{{worker=\"nuka-server\"}} {server_rss}"
        );
        for (worker, bytes) in &guard.worker_rss_bytes {
            if *worker == "nuka-server" {
                continue;
            }
            let _ = writeln!(out, "nuka_worker_rss_bytes{{worker=\"{worker}\"}} {bytes}");
        }

        out.push_str("# HELP nuka_gpu_vram_used_bytes GPU VRAM currently in use in bytes.\n");
        out.push_str("# TYPE nuka_gpu_vram_used_bytes gauge\n");
        let _ = writeln!(
            out,
            "nuka_gpu_vram_used_bytes {}",
            guard.gpu_vram_used_bytes
        );

        out.push_str("# HELP nuka_gpu_gateway_circuit_state GPU gateway circuit state (0=closed, 1=half_open, 2=open).\n");
        out.push_str("# TYPE nuka_gpu_gateway_circuit_state gauge\n");
        let _ = writeln!(
            out,
            "nuka_gpu_gateway_circuit_state {}",
            guard.gpu_gateway_circuit_state
        );

        let ram_avail = guard
            .ram_available_bytes
            .unwrap_or_else(read_proc_mem_available_bytes);
        out.push_str("# HELP nuka_ram_available_bytes Available system RAM in bytes.\n");
        out.push_str("# TYPE nuka_ram_available_bytes gauge\n");
        let _ = writeln!(out, "nuka_ram_available_bytes {ram_avail}");

        out.push_str("# HELP nuka_crl_age_seconds Age of the active delegated CRL in seconds.\n");
        out.push_str("# TYPE nuka_crl_age_seconds gauge\n");
        let _ = writeln!(out, "nuka_crl_age_seconds {}", guard.crl_age_seconds);

        out.push_str("# HELP nuka_backup_last_success_timestamp_seconds Unix timestamp of last successful backup.\n");
        out.push_str("# TYPE nuka_backup_last_success_timestamp_seconds gauge\n");
        let _ = writeln!(
            out,
            "nuka_backup_last_success_timestamp_seconds {}",
            guard.backup_last_success_timestamp_seconds
        );

        out.push_str(
            "# HELP nuka_audit_chain_head_id Latest security_audit_logs entry identifier.\n",
        );
        out.push_str("# TYPE nuka_audit_chain_head_id gauge\n");
        let _ = writeln!(
            out,
            "nuka_audit_chain_head_id {}",
            storage.audit_chain_head_id
        );

        out.push_str("# EOF\n");
        out
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_kib_field(content: &str, field_prefix: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix(field_prefix) {
            let kib_str = rest.split_whitespace().next()?;
            let kib = kib_str.parse::<u64>().ok()?;
            return Some(kib.saturating_mul(1024));
        }
    }
    None
}

fn read_proc_self_vmrss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| parse_proc_kib_field(&s, "VmRSS:"))
            .unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn read_proc_mem_available_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|s| parse_proc_kib_field(&s, "MemAvailable:"))
            .unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Inner `route_layer` that only runs for registered routes, normalizing `MatchedPath`
/// (or falling back to `req.uri().path()`) through the closed `ALLOWED_ROUTES` allowlist and
/// attaching the static label to response extensions. Unmatched 404/405 requests collapse to
/// `"/unmatched"`.
pub(crate) async fn tag_matched_route_middleware(req: Request<Body>, next: Next) -> Response<Body> {
    let raw_route = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|p| p.as_str())
        .unwrap_or_else(|| req.uri().path());
    let label = MetricsRegistry::normalize_route(raw_route);
    let mut resp = next.run(req).await;
    resp.extensions_mut().insert(MatchedRouteLabel(label));
    resp
}

/// Outer `layer` that records HTTP request counts for both matched routes and unmatched 404/405
/// responses under a strictly bounded allowlist (`"/unmatched"` fallback).
pub(crate) async fn metrics_http_middleware(
    State(state): State<Arc<AuditHttpState>>,
    req: Request<Body>,
    next: Next,
) -> Response<Body> {
    let resp = next.run(req).await;
    let route = resp
        .extensions()
        .get::<MatchedRouteLabel>()
        .map(|l| l.0)
        .unwrap_or("/unmatched");
    state
        .metrics
        .record_http_request(route, resp.status().as_u16());
    resp
}

/// `GET /metrics` handler emitting OpenMetrics 1.0.0 text with hardened headers and 0 PII.
pub(crate) async fn handle_get_metrics(State(state): State<Arc<AuditHttpState>>) -> Response<Body> {
    let trace_id = state.next_trace_id();
    let Ok(snapshot) = collect_storage_metrics(&state.pool, &state.tenant_id) else {
        return problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "metrics-unavailable",
            "Service Unavailable",
            "unable to collect storage metrics snapshot",
            &trace_id,
        );
    };

    let body = state.metrics.render_openmetrics(&snapshot);
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(OPENMETRICS_CONTENT_TYPE),
    );
    attach_hardened_headers(headers, &trace_id);
    resp
}
