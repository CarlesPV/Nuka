//! Frozen OpenAPI 3.1.0 specification generator for Nuka v5.4.0 API v1.
//! Uses `utoipa` 6.0.0 `ToSchema` derives and builders to cover the full closed
//! API v1 catalog from `docs/03_Documento_de_Arquitectura.md` section 6.1.
//! Zero `/test/*` routes, zero `/v1/chat/completions`, zero floats in signed schemas,
//! zero PII/HMAC path parameters on `/api/v1/rgpd/subjects/*`, deterministic JSON output.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use utoipa::ToSchema;
use utoipa::openapi::extensions::ExtensionsBuilder;
use utoipa::openapi::path::{
    HttpMethod, OperationBuilder, ParameterBuilder, ParameterIn, PathItem,
};
use utoipa::openapi::request_body::RequestBodyBuilder;
use utoipa::openapi::response::{ResponseBuilder, ResponsesBuilder};
use utoipa::openapi::schema::{ComponentsBuilder, Ref};
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityRequirement, SecurityScheme};
use utoipa::openapi::{
    ContentBuilder, InfoBuilder, LicenseBuilder, OpenApi, OpenApiBuilder, OpenApiVersion,
    PathsBuilder, ServerBuilder,
};

use crate::http::audit::{AuditSealDto, DrAckRequest, DrChallengeRequest};
use crate::http::health::{HealthzResponse, ReadyzResponse};
use crate::http::l3::DevicePushEndpointRequest;
use crate::http::rag::{
    RagChunkResultDto, RagDocumentIngestRequest, RagDocumentIngestResponse,
    RagDocumentListResponse, RagDocumentSummaryDto, RagSearchRequest, RagSearchResponse,
};

const PROBLEM_JSON: &str = "application/problem+json";
const APPLICATION_JSON: &str = "application/json";
const OCTET_STREAM: &str = "application/octet-stream";

/// RFC 9457 Problem Details error envelope returned by all API v1 error paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ProblemDetails)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub problem_type: String,
    pub title: String,
    pub status: u16,
    pub detail: String,
    pub trace_id: String,
}

/// Ed25519-signed checkpoint anchored to the latest audit seal and log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditCheckpointDto {
    pub max_id: i64,
    pub epoch_id: i64,
    pub audit_key_epoch: u32,
    pub entry_mac: String,
    pub server_sig_ed25519: String,
}

/// Cursor-paginated response for `GET /api/v1/audit/epochs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditEpochsResponse {
    pub v: u32,
    pub seals: Vec<AuditSealDto>,
    pub next_cursor: Option<i64>,
    pub audit_checkpoint: AuditCheckpointDto,
}

/// Response for `POST /api/v1/audit/dr-challenge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DrChallengeResponse {
    pub v: u32,
    pub tenant_id: String,
    pub restored_epoch_id: i64,
    pub client_prev_known_epoch: i64,
    pub new_epoch_id: i64,
    pub dr_challenge_nonce: String,
    pub expires_at: String,
}

/// Response for `POST /api/v1/audit/dr-ack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DrAckResponse {
    pub v: u32,
    pub seal: AuditSealDto,
    pub audit_checkpoint: AuditCheckpointDto,
}

/// Signed request for `POST /api/v1/auth/refresh` (`nuka-refresh-pop-v1\0`).
/// Zero floating-point fields (RFC 8785 JCS invariant).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthRefreshRequest {
    pub v: u32,
    pub device_id: String,
    pub refresh_token: String,
    pub client_timestamp: i64,
    pub client_signature_es256: String,
}

/// Signed response for `POST /api/v1/auth/refresh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthRefreshResponse {
    pub v: u32,
    pub access_token_paseto: String,
    pub refresh_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub expires_in_secs: u32,
    pub auth_epoch: u32,
}

/// Signed request for `POST /api/v1/l3/actions/{action_id}/resolve` (`nuka-l3-approval-v1\0`).
/// Zero floating-point fields (RFC 8785 JCS invariant).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct L3ResolveRequest {
    pub v: u32,
    pub action_id: String,
    pub decision: String,
    pub edited_patch_json: Option<String>,
    pub challenge_nonce: String,
    pub client_timestamp: i64,
    pub client_signature_es256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_canonical_args_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_secs: Option<u64>,
}

/// Signed request for `POST /api/v1/l3/actions/{action_id}/inquiry-response` (`nuka-l3-inquiry-v1\0`).
/// Zero floating-point fields (RFC 8785 JCS invariant).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct L3InquiryResponseRequest {
    pub v: u32,
    pub action_id: String,
    pub inquiry_response: String,
    pub challenge_nonce: String,
    pub client_timestamp: i64,
    pub client_signature_es256: String,
}

/// Signed request for `POST /api/v1/l3/actions/{action_id}/reconcile` (`nuka-l3-reconcile-v1\0`).
/// Zero floating-point fields (RFC 8785 JCS invariant).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct L3ReconcileRequest {
    pub v: u32,
    pub action_id: String,
    pub reconciled_outcome: String,
    pub evidence_note_0pii: Option<String>,
    pub client_timestamp: i64,
    pub client_signature_es256: String,
}

/// Blind-index HMAC reference for ARSOLP subject operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SubjectHmacRef {
    pub blind_key_version: u32,
    pub hmac: String,
}

/// Body-only ARSOLP subject request (zero PII/HMAC in URL paths, zero floats).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RgpdSubjectRequest {
    pub v: u32,
    pub subject_identifier_normalized: Option<String>,
    pub subject_hmacs: Option<Vec<SubjectHmacRef>>,
    pub dual_sig_auditor_es256: Option<String>,
    pub dual_sig_owner_es256: Option<String>,
}

/// ARSOLP subject operation response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RgpdSubjectResponse {
    pub v: u32,
    pub matched_count: u64,
    pub tombstone_receipt_id: Option<String>,
    pub trace_id: String,
}

/// Request payload for `POST /api/v1/rgpd/tombstones/restore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TombstoneRestoreRequest {
    pub v: u32,
    pub manifest_json: String,
    pub ledger_base64: String,
}

/// Device pairing request (`POST /api/v1/devices/pair`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DevicePairRequest {
    pub v: u32,
    pub bootstrap_token: String,
    pub device_pubkey_spki_b64: String,
    pub attestation_chain_b64: Vec<String>,
    pub pop_signature_es256: String,
    pub device_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
}

/// Device pairing SAS confirmation request (`POST /api/v1/devices/{id}/confirm-sas`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfirmSasRequest {
    pub v: u32,
    pub bootstrap_token: String,
    pub sas_code_6: String,
    pub server_confirm_otp: String,
    pub pop_signature_es256: String,
}

/// Dual-signed device key rotation request (`POST /api/v1/devices/{id}/rotate-key`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceRotateKeyRequest {
    pub v: u32,
    pub new_device_pubkey_spki_b64: String,
    pub attestation_chain_b64: Vec<String>,
    pub outgoing_signature_es256: String,
    pub incoming_signature_es256: String,
    pub client_timestamp: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_challenge_hex: Option<String>,
}

/// Device revocation request (`POST /api/v1/devices/{id}/revoke`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceRevokeRequest {
    pub v: u32,
    pub reason_code: String,
}

/// Device inventory entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceSummaryDto {
    pub device_id: String,
    pub user_id: String,
    pub pairing_state: String,
    pub hardware_attestation_tier: String,
    pub crl_verification_status: String,
    pub host_spki_confirmed: bool,
    pub revoked_at: Option<String>,
}

/// Flat response for `POST /api/v1/devices/{id}/confirm-sas`.
/// Strict non-breaking structural superset of `DeviceSummaryDto`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfirmSasResponse {
    pub device_id: String,
    pub user_id: String,
    pub pairing_state: String,
    pub hardware_attestation_tier: String,
    pub crl_verification_status: String,
    pub host_spki_confirmed: bool,
    pub revoked_at: Option<String>,
    pub access_token_paseto: String,
    pub refresh_token: String,
    pub session_id: String,
    pub expires_in_secs: u32,
    pub auth_epoch: u32,
}

/// Paginated device inventory response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceListResponse {
    pub v: u32,
    pub devices: Vec<DeviceSummaryDto>,
    pub next_cursor: Option<String>,
}

/// Ephemeral single-use WebSocket ticket response (`POST /api/v1/ws/ticket`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WsTicketResponse {
    pub v: u32,
    pub ticket: String,
    pub ttl_secs: u32,
}

/// Language capability entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SupportedLanguageDto {
    pub code: String,
    pub stt_sla: String,
    pub tts_native: bool,
    pub pii_ner_verified: bool,
}

/// Capabilities discovery response (`GET /api/v1/capabilities`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CapabilitiesResponse {
    pub v: u32,
    pub sku: String,
    pub active_packs: Vec<String>,
    pub supported_languages: Vec<SupportedLanguageDto>,
}

/// Create conversation request (`POST /api/v1/conversations`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConversationCreateRequest {
    pub v: u32,
    pub title: Option<String>,
}

/// Conversation summary entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConversationSummaryDto {
    pub conversation_id: String,
    pub is_tainted: bool,
    pub created_at: String,
}

/// Paginated conversation list response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConversationListResponse {
    pub v: u32,
    pub conversations: Vec<ConversationSummaryDto>,
    pub next_cursor: Option<String>,
}

/// Conversation message DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MessageDto {
    pub message_id: String,
    pub role: String,
    pub content: String,
    pub is_tainted: bool,
    pub created_at: String,
}

/// Paginated message history response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MessageListResponse {
    pub v: u32,
    pub messages: Vec<MessageDto>,
    pub next_cursor: Option<String>,
}

/// Memory update payload (`PATCH /api/v1/memories`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MemoryUpdateRequest {
    pub v: u32,
    pub memory_id: String,
    pub content: String,
}

/// Memory item DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MemorySummaryDto {
    pub memory_id: String,
    pub content: String,
    pub confirmed: bool,
    pub updated_at: String,
}

/// Paginated memories response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MemoryListResponse {
    pub v: u32,
    pub memories: Vec<MemorySummaryDto>,
    pub next_cursor: Option<String>,
}

/// Context rule upsert payload (`PUT /api/v1/rules`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RulePutRequest {
    pub v: u32,
    pub rule_id: Option<String>,
    pub max_autonomy_level: String,
    pub quiet_hours_json: Option<String>,
}

/// Context rule list response (`GET /api/v1/rules`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleListResponse {
    pub v: u32,
    pub rules_json: Vec<String>,
    pub next_cursor: Option<String>,
}

/// Meeting consent registration payload (`POST /api/v1/meetings/consent`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MeetingConsentRequest {
    pub v: u32,
    pub legal_basis: String,
    pub diarization_applied: bool,
    pub participant_hmacs_json: String,
}

/// Meeting consent withdrawal payload (`POST /api/v1/meetings/consent/withdraw`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MeetingConsentWithdrawRequest {
    pub v: u32,
    pub consent_record_id: String,
}

/// Meeting consent record response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MeetingConsentResponse {
    pub v: u32,
    pub consent_record_id: String,
    pub status: String,
    pub updated_at: String,
}

/// Streaming ingestion response (`POST /api/v1/ingest/stream`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct IngestStreamResponse {
    pub v: u32,
    pub blob_id: String,
    pub byte_length: u64,
    pub status: String,
}

/// L3 HITL action summary entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct L3ActionSummaryDto {
    pub action_id: String,
    pub tool_name: String,
    pub status: String,
    pub challenge_nonce: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_module: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_classification: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_tainted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_display: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_ascii_punycode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_canonical_args_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_canonical_args_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_args_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editable_fields_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_inquiry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inquiry_response: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_lease_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_idempotency_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciled_outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_now: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// Paginated L3 HITL inbox response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct L3ActionListResponse {
    pub v: u32,
    pub actions: Vec<L3ActionSummaryDto>,
    pub next_cursor: Option<String>,
}

/// L3 action state transition response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct L3ActionStatusResponse {
    pub v: u32,
    pub action_id: String,
    pub status: String,
    pub trace_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_lease_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_idempotency_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciled_outcome: Option<String>,
}

/// In-app AI abuse report payload (`POST /api/v1/reports/ai-abuse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AiAbuseReportRequest {
    pub v: u32,
    pub category: String,
    pub trace_id_ref: Option<String>,
    pub note_0pii: Option<String>,
}

/// AI abuse report receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AiAbuseReportResponse {
    pub v: u32,
    pub report_id: String,
    pub status: String,
}

/// Local system health telemetry response (`GET /api/v1/system/health`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SystemHealthResponse {
    pub v: u32,
    pub sku: String,
    pub active_node: String,
    pub ram_available_mib: u64,
    pub vram_used_mib: u64,
    pub crl_max_age_days: u32,
    pub crl_age_days: Option<u32>,
    pub tombstone_count: u64,
}

/// Generic versioned acknowledgement payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GenericOkResponse {
    pub v: u32,
    pub status: String,
}

fn schema_ref(name: &str) -> Ref {
    Ref::from_schema_name(name)
}

fn json_content(schema_name: &str) -> utoipa::openapi::Content {
    ContentBuilder::new()
        .schema(Some(schema_ref(schema_name)))
        .build()
}

fn problem_response_entry(desc: &str) -> utoipa::openapi::response::Response {
    ResponseBuilder::new()
        .description(desc)
        .content(PROBLEM_JSON, json_content("ProblemDetails"))
        .build()
}

fn ok_json_response(desc: &str, schema_name: &str) -> utoipa::openapi::response::Response {
    ResponseBuilder::new()
        .description(desc)
        .content(APPLICATION_JSON, json_content(schema_name))
        .build()
}

fn bearer_security() -> SecurityRequirement {
    SecurityRequirement::new("bearer_paseto", Vec::<String>::new())
}

fn op_extensions(phase: &str, status: &str) -> utoipa::openapi::extensions::Extensions {
    ExtensionsBuilder::new()
        .add("x-nuka-phase", json!(phase))
        .add("x-nuka-status", json!(status))
        .build()
}

fn idempotency_header_param() -> utoipa::openapi::path::Parameter {
    ParameterBuilder::new()
        .name("Idempotency-Key")
        .parameter_in(ParameterIn::Header)
        .required(utoipa::openapi::Required::False)
        .description(Some(
            "Idempotency key (UUID v4/ULID, TTL 24h, printable ASCII 1..=128)",
        ))
        .schema(Some(
            utoipa::openapi::ObjectBuilder::new()
                .schema_type(utoipa::openapi::schema::Type::String)
                .build(),
        ))
        .build()
}

fn idempotency_header_required_param() -> utoipa::openapi::path::Parameter {
    ParameterBuilder::new()
        .name("Idempotency-Key")
        .parameter_in(ParameterIn::Header)
        .required(utoipa::openapi::Required::True)
        .description(Some(
            "Required idempotency key (printable ASCII 1..=128, TTL 24h)",
        ))
        .schema(Some(
            utoipa::openapi::ObjectBuilder::new()
                .schema_type(utoipa::openapi::schema::Type::String)
                .build(),
        ))
        .build()
}

fn path_param(name: &str, desc: &str) -> utoipa::openapi::path::Parameter {
    ParameterBuilder::new()
        .name(name)
        .parameter_in(ParameterIn::Path)
        .required(utoipa::openapi::Required::True)
        .description(Some(desc))
        .schema(Some(
            utoipa::openapi::ObjectBuilder::new()
                .schema_type(utoipa::openapi::schema::Type::String)
                .build(),
        ))
        .build()
}

fn optional_query_param(name: &str, desc: &str) -> utoipa::openapi::path::Parameter {
    ParameterBuilder::new()
        .name(name)
        .parameter_in(ParameterIn::Query)
        .required(utoipa::openapi::Required::False)
        .description(Some(desc))
        .schema(Some(
            utoipa::openapi::ObjectBuilder::new()
                .schema_type(utoipa::openapi::schema::Type::String)
                .build(),
        ))
        .build()
}

fn query_cursor_param() -> utoipa::openapi::path::Parameter {
    ParameterBuilder::new()
        .name("cursor")
        .parameter_in(ParameterIn::Query)
        .required(utoipa::openapi::Required::False)
        .description(Some("Opaque pagination cursor"))
        .schema(Some(
            utoipa::openapi::ObjectBuilder::new()
                .schema_type(utoipa::openapi::schema::Type::String)
                .build(),
        ))
        .build()
}

fn query_limit_param() -> utoipa::openapi::path::Parameter {
    ParameterBuilder::new()
        .name("limit")
        .parameter_in(ParameterIn::Query)
        .required(utoipa::openapi::Required::False)
        .description(Some("Page size (default 50, max 100)"))
        .schema(Some(
            utoipa::openapi::ObjectBuilder::new()
                .schema_type(utoipa::openapi::schema::Type::Integer)
                .minimum(Some(1))
                .maximum(Some(100))
                .build(),
        ))
        .build()
}

fn json_body(schema_name: &str) -> utoipa::openapi::request_body::RequestBody {
    RequestBodyBuilder::new()
        .required(Some(utoipa::openapi::Required::True))
        .content(APPLICATION_JSON, json_content(schema_name))
        .build()
}

fn binary_body() -> utoipa::openapi::request_body::RequestBody {
    RequestBodyBuilder::new()
        .required(Some(utoipa::openapi::Required::True))
        .content(
            OCTET_STREAM,
            ContentBuilder::new()
                .schema(Some(
                    utoipa::openapi::ObjectBuilder::new()
                        .schema_type(utoipa::openapi::schema::Type::String)
                        .format(Some(utoipa::openapi::SchemaFormat::KnownFormat(
                            utoipa::openapi::KnownFormat::Byte,
                        )))
                        .build(),
                ))
                .build(),
        )
        .build()
}

fn standard_error_responses(builder: ResponsesBuilder) -> ResponsesBuilder {
    builder
        .response("400", problem_response_entry("Bad Request (RFC 9457)"))
        .response("401", problem_response_entry("Unauthorized (RFC 9457)"))
        .response("403", problem_response_entry("Forbidden (RFC 9457)"))
        .response(
            "429",
            problem_response_entry("Too Many Requests (RFC 9457)"),
        )
        .response(
            "503",
            problem_response_entry("Service Unavailable (RFC 9457)"),
        )
}

#[allow(clippy::too_many_arguments)]
fn build_op(
    op_id: &str,
    summary: &str,
    tag: &str,
    phase: &str,
    status: &str,
    requires_auth: bool,
    params: Vec<utoipa::openapi::path::Parameter>,
    req_body: Option<utoipa::openapi::request_body::RequestBody>,
    ok_schema: &str,
    include_errors: bool,
) -> utoipa::openapi::path::Operation {
    let mut responses = ResponsesBuilder::new().response("200", ok_json_response("OK", ok_schema));
    if include_errors {
        responses = standard_error_responses(responses);
    }

    let mut builder = OperationBuilder::new()
        .operation_id(Some(op_id))
        .summary(Some(summary))
        .tag(tag)
        .extensions(Some(op_extensions(phase, status)))
        .parameters(Some(params))
        .request_body(req_body)
        .responses(responses.build());

    if requires_auth {
        builder = builder.security(bearer_security());
    }
    builder.build()
}

fn build_components() -> utoipa::openapi::Components {
    ComponentsBuilder::new()
        .security_scheme(
            "bearer_paseto",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("PASETO v4.public")
                    .description(Some(
                        "PASETO v4.public access token (exp <= 15 min) signed by server_ed25519_paseto",
                    ))
                    .build(),
            ),
        )
        .schema_from::<ProblemDetails>()
        .schema_from::<HealthzResponse>()
        .schema_from::<ReadyzResponse>()
        .schema_from::<AuditSealDto>()
        .schema_from::<AuditCheckpointDto>()
        .schema_from::<AuditEpochsResponse>()
        .schema_from::<DrChallengeRequest>()
        .schema_from::<DrChallengeResponse>()
        .schema_from::<DrAckRequest>()
        .schema_from::<DrAckResponse>()
        .schema_from::<AuthRefreshRequest>()
        .schema_from::<AuthRefreshResponse>()
        .schema_from::<L3ResolveRequest>()
        .schema_from::<L3InquiryResponseRequest>()
        .schema_from::<L3ReconcileRequest>()
        .schema_from::<SubjectHmacRef>()
        .schema_from::<RgpdSubjectRequest>()
        .schema_from::<RgpdSubjectResponse>()
        .schema_from::<TombstoneRestoreRequest>()
        .schema_from::<DevicePairRequest>()
        .schema_from::<DeviceConfirmSasRequest>()
        .schema_from::<DeviceRotateKeyRequest>()
        .schema_from::<DeviceRevokeRequest>()
        .schema_from::<DevicePushEndpointRequest>()
        .schema_from::<DeviceSummaryDto>()
        .schema_from::<DeviceConfirmSasResponse>()
        .schema_from::<DeviceListResponse>()
        .schema_from::<WsTicketResponse>()
        .schema_from::<SupportedLanguageDto>()
        .schema_from::<CapabilitiesResponse>()
        .schema_from::<ConversationCreateRequest>()
        .schema_from::<ConversationSummaryDto>()
        .schema_from::<ConversationListResponse>()
        .schema_from::<MessageDto>()
        .schema_from::<MessageListResponse>()
        .schema_from::<MemoryUpdateRequest>()
        .schema_from::<MemorySummaryDto>()
        .schema_from::<MemoryListResponse>()
        .schema_from::<RulePutRequest>()
        .schema_from::<RuleListResponse>()
        .schema_from::<MeetingConsentRequest>()
        .schema_from::<MeetingConsentWithdrawRequest>()
        .schema_from::<MeetingConsentResponse>()
        .schema_from::<IngestStreamResponse>()
        .schema_from::<L3ActionSummaryDto>()
        .schema_from::<L3ActionListResponse>()
        .schema_from::<L3ActionStatusResponse>()
        .schema_from::<AiAbuseReportRequest>()
        .schema_from::<AiAbuseReportResponse>()
        .schema_from::<SystemHealthResponse>()
        .schema_from::<GenericOkResponse>()
        .schema_from::<RagDocumentIngestRequest>()
        .schema_from::<RagDocumentSummaryDto>()
        .schema_from::<RagDocumentIngestResponse>()
        .schema_from::<RagDocumentListResponse>()
        .schema_from::<RagSearchRequest>()
        .schema_from::<RagChunkResultDto>()
        .schema_from::<RagSearchResponse>()
        .build()
}

fn build_paths() -> utoipa::openapi::Paths {
    let mut paths = PathsBuilder::new();

    // Loopback probes and OpenMetrics.
    paths = paths.path(
        "/healthz",
        PathItem::new(
            HttpMethod::Get,
            build_op(
                "get_healthz",
                "Loopback liveness probe",
                "health",
                "F0",
                "implemented",
                false,
                vec![],
                None,
                "HealthzResponse",
                false,
            ),
        ),
    );
    paths = paths.path(
        "/readyz",
        PathItem::new(
            HttpMethod::Get,
            OperationBuilder::new()
                .operation_id(Some("get_readyz"))
                .summary(Some("Loopback readiness probe (dual SQLCipher)"))
                .tag("health")
                .extensions(Some(op_extensions("F0", "implemented")))
                .responses(
                    ResponsesBuilder::new()
                        .response("200", ok_json_response("Ready", "ReadyzResponse"))
                        .response(
                            "503",
                            problem_response_entry("Service Unavailable (RFC 9457)"),
                        )
                        .build(),
                )
                .build(),
        ),
    );
    paths = paths.path(
        "/metrics",
        PathItem::new(
            HttpMethod::Get,
            OperationBuilder::new()
                .operation_id(Some("get_metrics"))
                .summary(Some("Loopback OpenMetrics exposition (0 PII)"))
                .tag("health")
                .extensions(Some(op_extensions("F0", "implemented")))
                .responses(
                    ResponsesBuilder::new()
                        .response(
                            "200",
                            ResponseBuilder::new()
                                .description("OpenMetrics 1.0.0 text exposition")
                                .content(
                                    "text/plain",
                                    ContentBuilder::new()
                                        .schema(Some(
                                            utoipa::openapi::ObjectBuilder::new()
                                                .schema_type(utoipa::openapi::schema::Type::String)
                                                .build(),
                                        ))
                                        .build(),
                                )
                                .content(
                                    "application/openmetrics-text",
                                    ContentBuilder::new()
                                        .schema(Some(
                                            utoipa::openapi::ObjectBuilder::new()
                                                .schema_type(utoipa::openapi::schema::Type::String)
                                                .build(),
                                        ))
                                        .build(),
                                )
                                .build(),
                        )
                        .response(
                            "503",
                            problem_response_entry("Service Unavailable (RFC 9457)"),
                        )
                        .build(),
                )
                .build(),
        ),
    );

    // Devices & Auth (F1B).
    paths = paths.path(
        "/api/v1/devices/pair",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "pair_device",
                "Register device with QR PoP and X.509 attestation",
                "devices",
                "F1B",
                "implemented",
                false,
                vec![idempotency_header_param()],
                Some(json_body("DevicePairRequest")),
                "DeviceSummaryDto",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/devices/{id}/confirm-sas",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "confirm_device_sas",
                "One-shot fail-closed SAS + 8-digit OTP confirmation",
                "devices",
                "F1B",
                "implemented",
                false,
                vec![path_param("id", "Device identifier")],
                Some(json_body("DeviceConfirmSasRequest")),
                "DeviceConfirmSasResponse",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/devices/{id}/rotate-key",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "rotate_device_key",
                "Dual-signed ES256 device key rotation",
                "devices",
                "F1B",
                "implemented",
                true,
                vec![
                    path_param("id", "Device identifier"),
                    idempotency_header_param(),
                ],
                Some(json_body("DeviceRotateKeyRequest")),
                "DeviceSummaryDto",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/devices",
        PathItem::new(
            HttpMethod::Get,
            build_op(
                "list_devices",
                "Paginated device inventory",
                "devices",
                "F1B",
                "implemented",
                true,
                vec![query_cursor_param(), query_limit_param()],
                None,
                "DeviceListResponse",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/devices/{id}/revoke",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "revoke_device",
                "Immediate device revocation (<500 ms WSS disconnect)",
                "devices",
                "F1B",
                "implemented",
                true,
                vec![
                    path_param("id", "Device identifier"),
                    idempotency_header_param(),
                ],
                Some(json_body("DeviceRevokeRequest")),
                "GenericOkResponse",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/devices/{id}/push-endpoint",
        PathItem::new(
            HttpMethod::Put,
            build_op(
                "update_device_push_endpoint",
                "Register encrypted UnifiedPush/ntfy endpoint URL for blind wakes",
                "devices",
                "F1B",
                "implemented",
                true,
                vec![path_param("id", "Device identifier")],
                Some(json_body("DevicePushEndpointRequest")),
                "GenericOkResponse",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/auth/refresh",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "refresh_auth",
                "Rotate opaque refresh token with ES256 PoP",
                "auth",
                "F1B",
                "implemented",
                false,
                vec![],
                Some(json_body("AuthRefreshRequest")),
                "AuthRefreshResponse",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/ws/ticket",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "issue_ws_ticket",
                "Issue single-use 30s WebSocket authentication ticket",
                "ws",
                "F1B",
                "implemented",
                true,
                vec![],
                None,
                "WsTicketResponse",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/ws",
        PathItem::new(
            HttpMethod::Get,
            OperationBuilder::new()
                .operation_id(Some("connect_ws"))
                .summary(Some("Duplex WebSocket channel (first-frame ticket auth)"))
                .tag("ws")
                .extensions(Some(op_extensions("F1B", "implemented")))
                .responses(
                    ResponsesBuilder::new()
                        .response(
                            "101",
                            ResponseBuilder::new()
                                .description("Switching Protocols to WebSocket")
                                .build(),
                        )
                        .response("401", problem_response_entry("Unauthorized (RFC 9457)"))
                        .build(),
                )
                .build(),
        ),
    );

    // Core assistant capabilities, conversations, memories, rules (F1A).
    paths = paths.path(
        "/api/v1/capabilities",
        PathItem::new(
            HttpMethod::Get,
            build_op(
                "get_capabilities",
                "Discover compiled packs and supported languages",
                "capabilities",
                "F1A",
                "implemented",
                true,
                vec![],
                None,
                "CapabilitiesResponse",
                true,
            ),
        ),
    );
    {
        let mut item = PathItem::new(
            HttpMethod::Get,
            build_op(
                "list_conversations",
                "List conversations (cursor pagination)",
                "conversations",
                "F1A",
                "implemented",
                true,
                vec![query_cursor_param(), query_limit_param()],
                None,
                "ConversationListResponse",
                true,
            ),
        );
        item.post = Some(build_op(
            "create_conversation",
            "Create a clean conversation",
            "conversations",
            "F1A",
            "implemented",
            true,
            vec![idempotency_header_param()],
            Some(json_body("ConversationCreateRequest")),
            "ConversationSummaryDto",
            true,
        ));
        paths = paths.path("/api/v1/conversations", item);
    }
    paths = paths.path(
        "/api/v1/conversations/{id}/messages",
        PathItem::new(
            HttpMethod::Get,
            build_op(
                "list_conversation_messages",
                "List chronological messages for a conversation",
                "conversations",
                "F1A",
                "implemented",
                true,
                vec![
                    path_param("id", "Conversation identifier"),
                    query_cursor_param(),
                    query_limit_param(),
                ],
                None,
                "MessageListResponse",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/conversations/{id}/fork-clean",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "fork_clean_conversation",
                "Fork an untainted conversation with zero inherited context",
                "conversations",
                "F1A",
                "implemented",
                true,
                vec![
                    path_param("id", "Conversation identifier"),
                    idempotency_header_param(),
                ],
                None,
                "ConversationSummaryDto",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/conversations/{id}/cancel",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "cancel_conversation_turn",
                "Cancel active generation / barge-in (<250 ms)",
                "conversations",
                "F1A",
                "implemented",
                true,
                vec![path_param("id", "Conversation identifier")],
                None,
                "GenericOkResponse",
                true,
            ),
        ),
    );
    {
        let mut item = PathItem::new(
            HttpMethod::Get,
            build_op(
                "list_memories",
                "List user memories (cursor pagination)",
                "memories",
                "F1A",
                "implemented",
                true,
                vec![query_cursor_param(), query_limit_param()],
                None,
                "MemoryListResponse",
                true,
            ),
        );
        item.patch = Some(build_op(
            "update_memory",
            "Update or confirm a user memory item",
            "memories",
            "F1A",
            "implemented",
            true,
            vec![idempotency_header_param()],
            Some(json_body("MemoryUpdateRequest")),
            "MemorySummaryDto",
            true,
        ));
        item.delete = Some(build_op(
            "delete_memory",
            "Delete a user memory item (<=500 ms)",
            "memories",
            "F1A",
            "implemented",
            true,
            vec![optional_query_param("memory_id", "Memory identifier")],
            None,
            "GenericOkResponse",
            true,
        ));
        paths = paths.path("/api/v1/memories", item);
    }
    {
        let mut item = PathItem::new(
            HttpMethod::Get,
            build_op(
                "list_rules",
                "List context rules",
                "rules",
                "F1A",
                "implemented",
                true,
                vec![query_cursor_param(), query_limit_param()],
                None,
                "RuleListResponse",
                true,
            ),
        );
        item.put = Some(build_op(
            "upsert_rule",
            "Create or update a context rule",
            "rules",
            "F1A",
            "implemented",
            true,
            vec![idempotency_header_param()],
            Some(json_body("RulePutRequest")),
            "GenericOkResponse",
            true,
        ));
        item.delete = Some(build_op(
            "delete_rule",
            "Delete a user-owned context rule",
            "rules",
            "F1A",
            "implemented",
            true,
            vec![optional_query_param("rule_id", "Rule identifier")],
            None,
            "GenericOkResponse",
            true,
        ));
        paths = paths.path("/api/v1/rules", item);
    }

    // Encrypted Hybrid RAG (F1B).
    {
        let mut item = PathItem::new(
            HttpMethod::Get,
            build_op(
                "list_rag_documents",
                "List encrypted RAG documents scoped to caller (cursor pagination)",
                "rag",
                "F1B",
                "implemented",
                true,
                vec![
                    query_cursor_param(),
                    query_limit_param(),
                    optional_query_param(
                        "include_ephemeral",
                        "Include ephemeral TERCEROS documents (true or false)",
                    ),
                ],
                None,
                "RagDocumentListResponse",
                true,
            ),
        );
        item.post = Some(build_op(
            "ingest_rag_document",
            "Chunk, embed, encrypt, and index a document into hybrid RAG storage",
            "rag",
            "F1B",
            "implemented",
            true,
            vec![idempotency_header_param()],
            Some(json_body("RagDocumentIngestRequest")),
            "RagDocumentIngestResponse",
            true,
        ));
        paths = paths.path("/api/v1/rag/documents", item);
    }
    paths = paths.path(
        "/api/v1/rag/documents/{id}",
        PathItem::new(
            HttpMethod::Delete,
            build_op(
                "delete_rag_document",
                "Forensically delete an encrypted RAG document and rebuild vec0",
                "rag",
                "F1B",
                "implemented",
                true,
                vec![path_param("id", "Document identifier")],
                None,
                "GenericOkResponse",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/rag/search",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "search_rag_documents",
                "Hybrid vector + FTS5 search with RRF, reranking, citations, and taint propagation",
                "rag",
                "F1B",
                "implemented",
                true,
                vec![],
                Some(json_body("RagSearchRequest")),
                "RagSearchResponse",
                true,
            ),
        ),
    );

    // Meetings & streaming ingestion (F1C).
    {
        let mut item = PathItem::new(
            HttpMethod::Get,
            build_op(
                "list_meeting_consents",
                "List meeting consent records",
                "meetings",
                "F1C",
                "planned",
                true,
                vec![query_cursor_param(), query_limit_param()],
                None,
                "MeetingConsentResponse",
                true,
            ),
        );
        item.post = Some(build_op(
            "create_meeting_consent",
            "Register explicit opt-in meeting consent",
            "meetings",
            "F1C",
            "planned",
            true,
            vec![idempotency_header_param()],
            Some(json_body("MeetingConsentRequest")),
            "MeetingConsentResponse",
            true,
        ));
        paths = paths.path("/api/v1/meetings/consent", item);
    }
    paths = paths.path(
        "/api/v1/meetings/consent/withdraw",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "withdraw_meeting_consent",
                "Withdraw meeting consent (GDPR Art. 7.3) and purge ephemeral audio",
                "meetings",
                "F1C",
                "planned",
                true,
                vec![idempotency_header_param()],
                Some(json_body("MeetingConsentWithdrawRequest")),
                "MeetingConsentResponse",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/ingest/stream",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "ingest_stream",
                "STREAM AEAD chunked upload (<=500 MiB)",
                "ingest",
                "F1C",
                "planned",
                true,
                vec![idempotency_header_param()],
                Some(binary_body()),
                "IngestStreamResponse",
                true,
            ),
        ),
    );

    // L3 HITL state machine (F1B).
    paths = paths.path(
        "/api/v1/l3/actions",
        PathItem::new(
            HttpMethod::Get,
            build_op(
                "list_l3_actions",
                "Paginated L3 HITL approval inbox",
                "l3",
                "F1B",
                "implemented",
                true,
                vec![
                    query_cursor_param(),
                    query_limit_param(),
                    optional_query_param("status", "Optional L3 action status filter"),
                ],
                None,
                "L3ActionListResponse",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/l3/actions/{action_id}/resolve",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "resolve_l3_action",
                "Sign L3 action resolution (APPROVE/APPROVE_EDITED/REJECT)",
                "l3",
                "F1B",
                "implemented",
                true,
                vec![
                    path_param("action_id", "L3 action identifier"),
                    idempotency_header_required_param(),
                ],
                Some(json_body("L3ResolveRequest")),
                "L3ActionStatusResponse",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/l3/actions/{action_id}/inquiry-response",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "respond_l3_inquiry",
                "Submit signed L3 INQUIRY answer (WAITING_DATA -> PENDING_REVIEW)",
                "l3",
                "F1B",
                "implemented",
                true,
                vec![
                    path_param("action_id", "L3 action identifier"),
                    idempotency_header_required_param(),
                ],
                Some(json_body("L3InquiryResponseRequest")),
                "L3ActionStatusResponse",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/l3/actions/{action_id}/reconcile",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "reconcile_l3_action",
                "Reconcile UNKNOWN_EXTERNAL_OUTCOME with signed ES256 attestation",
                "l3",
                "F1B",
                "implemented",
                true,
                vec![
                    path_param("action_id", "L3 action identifier"),
                    idempotency_header_required_param(),
                ],
                Some(json_body("L3ReconcileRequest")),
                "L3ActionStatusResponse",
                true,
            ),
        ),
    );

    // RGPD / ARSOLP body-only routes (F2, zero path parameters).
    for (slug, op_id, summary) in [
        (
            "erase",
            "rgpd_subject_erase",
            "Blind subject erasure (GDPR Art. 17)",
        ),
        (
            "restrict",
            "rgpd_subject_restrict",
            "Blind subject processing restriction (GDPR Art. 18)",
        ),
        (
            "access",
            "rgpd_subject_access",
            "Subject access request (GDPR Art. 15)",
        ),
        (
            "rectify",
            "rgpd_subject_rectify",
            "Subject rectification request (GDPR Art. 16)",
        ),
        (
            "export",
            "rgpd_subject_export",
            "Subject portability export (GDPR Art. 20)",
        ),
        (
            "object",
            "rgpd_subject_object",
            "Subject objection request (GDPR Art. 21)",
        ),
    ] {
        paths = paths.path(
            format!("/api/v1/rgpd/subjects/{slug}"),
            PathItem::new(
                HttpMethod::Post,
                build_op(
                    op_id,
                    summary,
                    "rgpd",
                    "F2",
                    "planned",
                    true,
                    vec![idempotency_header_param()],
                    Some(json_body("RgpdSubjectRequest")),
                    "RgpdSubjectResponse",
                    true,
                ),
            ),
        );
    }
    paths = paths.path(
        "/api/v1/rgpd/tombstones/restore",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "restore_rgpd_tombstones",
                "Restore NUKT tombstone mirror during BIP-39 DR",
                "rgpd",
                "F2",
                "planned",
                true,
                vec![idempotency_header_param()],
                Some(json_body("TombstoneRestoreRequest")),
                "GenericOkResponse",
                true,
            ),
        ),
    );

    // Audit & Disaster Recovery (F0 implemented).
    paths = paths.path(
        "/api/v1/audit/epochs",
        PathItem::new(
            HttpMethod::Get,
            build_op(
                "get_audit_epochs",
                "Read-only cursor-paginated audit epoch seals and signed checkpoint",
                "audit",
                "F0",
                "implemented",
                true,
                vec![query_cursor_param(), query_limit_param()],
                None,
                "AuditEpochsResponse",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/audit/dr-challenge",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "post_dr_challenge",
                "Issue single-use DR recovery challenge nonce (TTL 5 min)",
                "audit",
                "F0",
                "implemented",
                true,
                vec![idempotency_header_param()],
                Some(json_body("DrChallengeRequest")),
                "DrChallengeResponse",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/audit/dr-ack",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "post_dr_ack",
                "Confirm DR_RESTORE audit epoch with ES256 DER low-S signature",
                "audit",
                "F0",
                "implemented",
                true,
                vec![idempotency_header_required_param()],
                Some(json_body("DrAckRequest")),
                "DrAckResponse",
                true,
            ),
        ),
    );

    // Reports & System Health (F2).
    paths = paths.path(
        "/api/v1/reports/ai-abuse",
        PathItem::new(
            HttpMethod::Post,
            build_op(
                "report_ai_abuse",
                "Submit 0-PII AI abuse report (Google Play policy)",
                "reports",
                "F2",
                "implemented",
                true,
                vec![idempotency_header_param()],
                Some(json_body("AiAbuseReportRequest")),
                "AiAbuseReportResponse",
                true,
            ),
        ),
    );
    paths = paths.path(
        "/api/v1/system/health",
        PathItem::new(
            HttpMethod::Get,
            build_op(
                "get_system_health",
                "Local system telemetry for RF-26 visor",
                "system",
                "F2",
                "planned",
                true,
                vec![],
                None,
                "SystemHealthResponse",
                true,
            ),
        ),
    );

    paths.build()
}

/// Builds the raw `utoipa` OpenAPI 3.1.0 specification struct.
pub fn build_openapi_v1_spec() -> OpenApi {
    OpenApiBuilder::new()
        .openapi(OpenApiVersion::Version31)
        .info(
            InfoBuilder::new()
                .title("Nuka API")
                .version(env!("CARGO_PKG_VERSION"))
                .description(Some(
                    "Frozen Nuka v5.4.0 API v1 contract (RFC 9457 errors, PASETO v4.public auth, ES256 DER low-S hardware signatures, zero eval-harness routes).",
                ))
                .license(Some(
                    LicenseBuilder::new()
                        .name("PolyForm-Noncommercial-1.0.0")
                        .build(),
                ))
                .build(),
        )
        .servers(Some(vec![
            ServerBuilder::new()
                .url("http://127.0.0.1:8445")
                .description(Some("Loopback probes and OpenMetrics"))
                .build(),
            ServerBuilder::new()
                .url("https://nuka.internal:8443")
                .description(Some("TLS 1.3 + SPKI pinned API v1 over WireGuard/LAN"))
                .build(),
        ]))
        .components(Some(build_components()))
        .paths(build_paths())
        .build()
}

/// Compatibility alias for [`build_openapi_v1_spec`].
pub fn generate_openapi_spec() -> OpenApi {
    build_openapi_v1_spec()
}

fn canonicalize_json(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_json(v)))
                .collect();
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalize_json).collect()),
        other => other,
    }
}

/// Returns the deterministic canonical OpenAPI 3.1.0 document as `serde_json::Value`.
pub fn build_openapi_v1() -> Value {
    let spec = build_openapi_v1_spec();
    let raw = serde_json::to_value(spec).unwrap_or_else(|_| json!({}));
    canonicalize_json(raw)
}

/// Returns the deterministic canonical pretty-printed OpenAPI 3.1.0 JSON with trailing newline.
pub fn openapi_v1_json() -> String {
    let value = build_openapi_v1();
    let mut s = serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_owned());
    s.push('\n');
    s
}
