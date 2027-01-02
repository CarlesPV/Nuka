//! MCP protocol helpers: strict namespacing, Rust-authoritative tool policy,
//! Barrier 1 output sanitization, and `rmcp`/`schemars` conversions.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use nuka_domain::barrier1::{sanitize_untrusted_text, wrap_untrusted_with_nonce};
use nuka_domain::jcs::parse_json_no_float;
use nuka_domain::{DataClassification, RiskLevel, TaintState};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::pinning::{McpError, McpToolDescriptor};

const MAX_IDENT_LEN: usize = 64;

/// Maximum length (in Unicode scalar values) of untrusted MCP error/identifier fragments
/// surfaced in `McpError` messages after Barrier 1 sanitization.
pub(crate) const MAX_SANITIZED_ERROR_CHARS: usize = 256;

/// Sanitizes untrusted remote MCP text (error payloads, tool identifiers) through Barrier 1
/// and truncates to `<= MAX_SANITIZED_ERROR_CHARS` chars before embedding in errors.
pub(crate) fn sanitize_error_fragment(raw: &str) -> String {
    let clean = sanitize_untrusted_text(raw);
    clean.chars().take(MAX_SANITIZED_ERROR_CHARS).collect()
}

/// Validates an MCP pack or tool identifier segment (`[a-z0-9_-]+`, 1..=64 bytes).
pub(crate) fn validate_segment(seg: &str, kind: &'static str) -> Result<(), McpError> {
    if seg.is_empty() || seg.len() > MAX_IDENT_LEN {
        return Err(McpError::InvalidToolName(format!(
            "{kind} must be 1..={MAX_IDENT_LEN} bytes"
        )));
    }
    if !seg
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(McpError::InvalidToolName(format!(
            "{kind} contains forbidden characters: {}",
            sanitize_error_fragment(seg)
        )));
    }
    Ok(())
}

/// Builds a collision-free `<pack_id>.<tool_name>` identifier rejecting dots, slashes,
/// traversal, whitespace, uppercase, and empty strings.
pub fn namespace_tool_name(pack_id: &str, tool_name: &str) -> Result<String, McpError> {
    validate_segment(pack_id, "pack_id")?;
    validate_segment(tool_name, "tool_name")?;
    Ok(format!("{pack_id}.{tool_name}"))
}

/// Rust-authoritative risk policy mapping namespaced tool names to `RiskLevel`.
/// Fails closed on any unlisted tool; never trusts MCP server annotations.
#[derive(Debug, Clone, Default)]
pub struct ToolsPolicy {
    rules: BTreeMap<String, RiskLevel>,
}

impl ToolsPolicy {
    pub fn new(rules: BTreeMap<String, RiskLevel>) -> Self {
        Self { rules }
    }

    pub fn risk_for(&self, namespaced_tool: &str) -> Result<RiskLevel, McpError> {
        self.rules.get(namespaced_tool).copied().ok_or_else(|| {
            McpError::PolicyViolation(format!(
                "tool `{}` is not allowlisted in Rust ToolsPolicy",
                sanitize_error_fragment(namespaced_tool)
            ))
        })
    }
}

/// Output from an MCP tool invocation after Barrier 1 sanitization and nonce framing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedMcpOutput {
    pub classification: DataClassification,
    pub taint: TaintState,
    pub wrapped_text: String,
}

/// Sanitizes untrusted MCP output through Barrier 1, wraps it in a nonce delimiter,
/// and monotonically classifies it as `TERCEROS` / `Tainted`.
pub fn sanitize_and_wrap_mcp_output(
    raw: &str,
    nonce_hex: &str,
) -> Result<SanitizedMcpOutput, McpError> {
    let wrapped_text = wrap_untrusted_with_nonce(raw, nonce_hex)?;
    Ok(SanitizedMcpOutput {
        classification: DataClassification::Terceros,
        taint: TaintState::Tainted,
        wrapped_text,
    })
}

/// Validates namespacing, Rust policy membership, zero-float JSON schemas, and sanitizes
/// all untrusted tool descriptions via Barrier 1.
pub fn sanitize_tool_descriptors(
    pack_id: &str,
    tools: &[McpToolDescriptor],
    policy: &ToolsPolicy,
) -> Result<Vec<McpToolDescriptor>, McpError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(tools.len());

    for desc in tools {
        let namespaced = namespace_tool_name(pack_id, &desc.name)?;
        let _risk = policy.risk_for(&namespaced)?;
        if !seen.insert(namespaced.clone()) {
            return Err(McpError::Protocol(format!(
                "duplicate namespaced MCP tool: {namespaced}"
            )));
        }
        let _schema = parse_json_no_float(&desc.input_schema_json)?;
        let clean_description = sanitize_untrusted_text(&desc.description);
        out.push(McpToolDescriptor {
            name: desc.name.clone(),
            description: clean_description,
            input_schema_json: desc.input_schema_json.clone(),
        });
    }

    Ok(out)
}

/// Typed arguments for the Class A `nuka-mcp-ics` `parse_ics` tool.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ParseIcsArgs {
    /// Raw UTF-8 RFC 5545 calendar content (capped at 2 MiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ics_text: Option<String>,
    /// Base64-encoded RFC 5545 calendar bytes (capped at 2 MiB decoded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ics_base64: Option<String>,
}

/// Converts a canonical `McpToolDescriptor` into an `rmcp::model::Tool`.
pub fn to_rmcp_tool(desc: &McpToolDescriptor) -> Result<rmcp::model::Tool, McpError> {
    let schema_val = parse_json_no_float(&desc.input_schema_json)?;
    let schema_obj: Map<String, Value> = match schema_val {
        Value::Object(map) => map,
        _ => {
            return Err(McpError::Protocol(format!(
                "MCP tool `{}` input_schema must be a JSON object",
                sanitize_error_fragment(&desc.name)
            )));
        }
    };

    let mut tool = rmcp::model::Tool::default();
    tool.name = Cow::Owned(desc.name.clone());
    tool.description = Some(Cow::Owned(desc.description.clone()));
    tool.input_schema = Arc::new(schema_obj);
    Ok(tool)
}

/// Converts an `rmcp::model::Tool` into a canonical `McpToolDescriptor`, rejecting floats.
pub fn from_rmcp_tool(tool: &rmcp::model::Tool) -> Result<McpToolDescriptor, McpError> {
    let schema_json = serde_json::to_string(tool.input_schema.as_ref())
        .map_err(|e| McpError::Protocol(format!("serialize rmcp input_schema failed: {e}")))?;
    let _ = parse_json_no_float(&schema_json)?;
    Ok(McpToolDescriptor {
        name: tool.name.to_string(),
        description: tool.description.as_deref().unwrap_or_default().to_owned(),
        input_schema_json: schema_json,
    })
}

/// Generates the canonical JSON Schema string for `ParseIcsArgs` via `schemars`.
pub fn parse_ics_input_schema_json() -> Result<String, McpError> {
    let schema = schemars::schema_for!(ParseIcsArgs);
    let json = serde_json::to_string(&schema)
        .map_err(|e| McpError::Protocol(format!("serialize ParseIcsArgs schema failed: {e}")))?;
    let _ = parse_json_no_float(&json)?;
    Ok(json)
}
