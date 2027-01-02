#![deny(unsafe_code)]

//! Personal productivity pack (`CalendarProvider`: CalDAV priority, BYO-OAuth, `.ics` sandbox).
//!
//! Enforces:
//! - Authoritative L0/L1/L3 risk classification for calendar actions.
//! - `SafeHttpCalendarTransport` restricted to `PublicStrict` and `CorporateIntranetAllowlist`
//!   with bounded timeout (`<= 15 s`) and response cap (`<= 2 MiB`).
//! - Sandboxed `.ics` parsing (`<= 2 MiB`, profile `"mcp_class_a"`, Barrier 1 nonce wrapping,
//!   `DataClassification::Terceros`, `TaintState::Tainted`).
//! - F1B personal/synthetic scope restriction until F2 EIPD.
//! - Strict HTTPS-only URL builders rejecting CRLF, control chars, path traversal, and injection.

use std::time::Duration;

use nuka_domain::barrier1::{sanitize_untrusted_text, wrap_untrusted_with_nonce};
use nuka_domain::{DataClassification, DomainError, RiskLevel, ScopedUserCtx, TaintState};
use nuka_infra_common::http_client::{
    SafeHttpClient, SafeHttpConfig, SafeHttpProfile, read_bounded_bytes,
};
use nuka_ports::{CalendarProvider, SandboxRunner};
use serde::{Deserialize, Serialize};
use url::Url;

/// Canonical pack identifier used for `<pack_id>.<tool_name>` namespacing.
pub const PACK_ID: &str = "pack-personal";

/// Hard upper bound for `.ics` payloads and calendar HTTP responses (2 MiB).
pub const MAX_ICS_BYTES: usize = 2 * 1024 * 1024;

/// Maximum connect timeout for calendar HTTP requests.
const CALENDAR_CONNECT_TIMEOUT_SECS: u64 = 5;

/// Maximum total timeout for calendar HTTP requests (`<= 15 s`).
const CALENDAR_HTTP_TIMEOUT_SECS: u64 = 15;

/// Default deterministic query bounds used when listing IDs via `CalendarProvider`
/// without accessing wall-clock time.
const DEFAULT_CALDAV_START_UTC: &str = "19700101T000000Z";
const DEFAULT_CALDAV_END_UTC: &str = "20991231T235959Z";
const DEFAULT_GOOGLE_TIME_MIN: &str = "1970-01-01T00:00:00Z";
const DEFAULT_GOOGLE_TIME_MAX: &str = "2099-12-31T23:59:59Z";

/// Supported calendar operations mapped to authoritative L0-L3 risk levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CalendarActionKind {
    ReadEvents,
    CheckConflicts,
    ProposeLocalReminder,
    SendExternalInvite,
    CancelExternalEvent,
}

/// Returns the authoritative risk level for a calendar action.
pub const fn risk_level_for_calendar_action(kind: CalendarActionKind) -> RiskLevel {
    match kind {
        CalendarActionKind::ReadEvents | CalendarActionKind::CheckConflicts => RiskLevel::L0,
        CalendarActionKind::ProposeLocalReminder => RiskLevel::L1,
        CalendarActionKind::SendExternalInvite | CalendarActionKind::CancelExternalEvent => {
            RiskLevel::L3
        }
    }
}

/// Supported calendar backends for `pack-personal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CalendarBackend {
    CalDav { base_url: String },
    GoogleCalendarByoOAuth { calendar_id: String },
}

/// Configuration for `PersonalCalendarAdapter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarPackConfig {
    pub backend: CalendarBackend,
    pub personal_synthetic_only: bool,
    pub is_corporate_account: bool,
}

/// Transport abstraction allowing deterministic unit testing with zero network calls.
pub trait CalendarHttpTransport: Send + Sync {
    fn fetch_events_raw(
        &self,
        url: &str,
        method: &str,
        body: Option<&str>,
    ) -> Result<String, DomainError>;
}

/// Hardened HTTP transport backed by `SafeHttpClient`.
///
/// Accepts strictly `SafeHttpProfile::PublicStrict` or
/// `SafeHttpProfile::CorporateIntranetAllowlist` and rejects all other profiles fail-closed.
pub struct SafeHttpCalendarTransport {
    client: SafeHttpClient,
    profile: SafeHttpProfile,
}

impl SafeHttpCalendarTransport {
    /// Builds a calendar transport restricted to `PublicStrict` or `CorporateIntranetAllowlist`.
    pub fn new(profile: SafeHttpProfile) -> Result<Self, DomainError> {
        match profile {
            SafeHttpProfile::PublicStrict | SafeHttpProfile::CorporateIntranetAllowlist => {
                let cfg = SafeHttpConfig::for_profile(profile).with_timeouts(
                    Duration::from_secs(CALENDAR_CONNECT_TIMEOUT_SECS),
                    Duration::from_secs(CALENDAR_HTTP_TIMEOUT_SECS),
                );
                let client = SafeHttpClient::new(cfg)
                    .map_err(|err| DomainError::PolicyViolation(err.to_string()))?;
                Ok(Self { client, profile })
            }
            other => Err(DomainError::PolicyViolation(format!(
                "profile `{}` is not permitted for pack-personal calendar transport",
                other.as_str()
            ))),
        }
    }

    /// Returns the active SSRF isolation profile.
    pub fn profile(&self) -> SafeHttpProfile {
        self.profile
    }

    /// Executes an HTTPS GET validated by `SafeHttpClient` with a `<= 2 MiB` response cap.
    pub async fn fetch_get_bounded(&self, url: &str) -> Result<String, DomainError> {
        validate_https_url(url)?;
        let resp = self
            .client
            .get_validated(url, Vec::new())
            .await
            .map_err(|err| DomainError::PortFailure(err.to_string()))?;
        let bytes = read_bounded_bytes(resp, MAX_ICS_BYTES)
            .await
            .map_err(|err| DomainError::PortFailure(err.to_string()))?;
        String::from_utf8(bytes)
            .map_err(|err| DomainError::PortFailure(format!("invalid UTF-8 response: {err}")))
    }
}

impl CalendarHttpTransport for SafeHttpCalendarTransport {
    fn fetch_events_raw(
        &self,
        url: &str,
        method: &str,
        body: Option<&str>,
    ) -> Result<String, DomainError> {
        validate_https_url(url)?;
        match method {
            "GET" => {
                if body.is_some() {
                    return Err(DomainError::PolicyViolation(
                        "GET request must not carry a body".to_owned(),
                    ));
                }
                if tokio::runtime::Handle::try_current().is_ok() {
                    return Err(DomainError::PortFailure(
                        "sync CalendarHttpTransport called inside Tokio runtime; use fetch_get_bounded"
                            .to_owned(),
                    ));
                }
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|err| DomainError::PortFailure(err.to_string()))?;
                rt.block_on(self.fetch_get_bounded(url))
            }
            "REPORT" => Err(DomainError::PortFailure(
                "SafeHttpCalendarTransport REPORT requires dedicated CalDAV async client"
                    .to_owned(),
            )),
            _ => Err(DomainError::PolicyViolation(format!(
                "unsupported calendar HTTP method `{method}`"
            ))),
        }
    }
}

/// Enforces the F1B personal/synthetic calendar scope restriction until F2 EIPD sign-off.
pub fn check_f1b_calendar_scope(
    personal_synthetic_only: bool,
    is_corporate_account: bool,
) -> Result<(), DomainError> {
    if personal_synthetic_only && is_corporate_account {
        return Err(DomainError::PolicyViolation(
            "corporate calendar accounts are blocked in F1B personal/synthetic mode until F2 EIPD"
                .to_owned(),
        ));
    }
    Ok(())
}

fn has_crlf_or_control(s: &str) -> bool {
    s.bytes()
        .any(|b| b == 0 || b == b'\r' || b == b'\n' || b < 0x20 || b == 0x7f)
}

fn validate_https_url(raw: &str) -> Result<Url, DomainError> {
    if raw.trim().is_empty() || has_crlf_or_control(raw) {
        return Err(DomainError::PolicyViolation(
            "calendar URL must be non-empty and free of CRLF or control characters".to_owned(),
        ));
    }
    let parsed = Url::parse(raw)
        .map_err(|err| DomainError::PolicyViolation(format!("invalid calendar URL: {err}")))?;
    if parsed.scheme() != "https" {
        return Err(DomainError::PolicyViolation(
            "calendar URL must use https scheme".to_owned(),
        ));
    }
    if !parsed.has_host() {
        return Err(DomainError::PolicyViolation(
            "calendar URL must include a host".to_owned(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DomainError::PolicyViolation(
            "calendar URL must not embed credentials".to_owned(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(DomainError::PolicyViolation(
            "calendar URL must not include a fragment".to_owned(),
        ));
    }
    Ok(parsed)
}

fn is_safe_ical_utc(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' {
        return false;
    }
    b[..8].iter().all(u8::is_ascii_digit) && b[9..15].iter().all(u8::is_ascii_digit)
}

fn is_safe_rfc3339_utc(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return false;
    }
    b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[17..19].iter().all(u8::is_ascii_digit)
}

fn is_safe_google_calendar_id(s: &str) -> bool {
    if s.is_empty() || s.len() > 256 || s.contains("..") {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b':'))
}

/// Builds a validated HTTPS CalDAV `REPORT` request `(url, xml_body)`.
///
/// Rejects non-HTTPS URLs, CRLF/control chars, embedded credentials, XML injection,
/// and timestamps not strictly matching `YYYYMMDDTHHMMSSZ`.
pub fn build_caldav_report_request(
    base_url: &str,
    start_utc: &str,
    end_utc: &str,
) -> Result<(String, String), DomainError> {
    let parsed = validate_https_url(base_url)?;
    if has_crlf_or_control(start_utc) || has_crlf_or_control(end_utc) {
        return Err(DomainError::PolicyViolation(
            "CalDAV timestamp contains CRLF or control characters".to_owned(),
        ));
    }
    if !is_safe_ical_utc(start_utc) || !is_safe_ical_utc(end_utc) {
        return Err(DomainError::PolicyViolation(
            "CalDAV timestamps must strictly match YYYYMMDDTHHMMSSZ".to_owned(),
        ));
    }
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<c:calendar-query xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">\
<d:prop><d:getetag/><c:calendar-data/></d:prop>\
<c:filter><c:comp-filter name=\"VCALENDAR\">\
<c:comp-filter name=\"VEVENT\">\
<c:time-range start=\"{start_utc}\" end=\"{end_utc}\"/>\
</c:comp-filter></c:comp-filter></c:filter></c:calendar-query>"
    );
    Ok((parsed.to_string(), body))
}

/// Builds a validated HTTPS Google Calendar v3 events listing URL.
///
/// Rejects path traversal, slashes, percent encoding, CRLF, control chars, or whitespace
/// in `calendar_id`, and enforces strict RFC 3339 UTC bounds (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn build_google_events_url(
    calendar_id: &str,
    time_min: &str,
    time_max: &str,
) -> Result<String, DomainError> {
    if !is_safe_google_calendar_id(calendar_id) {
        return Err(DomainError::PolicyViolation(
            "invalid Google calendar_id".to_owned(),
        ));
    }
    if has_crlf_or_control(time_min)
        || has_crlf_or_control(time_max)
        || !is_safe_rfc3339_utc(time_min)
        || !is_safe_rfc3339_utc(time_max)
    {
        return Err(DomainError::PolicyViolation(
            "Google Calendar bounds must strictly match YYYY-MM-DDTHH:MM:SSZ".to_owned(),
        ));
    }
    let base = format!("https://www.googleapis.com/calendar/v3/calendars/{calendar_id}/events");
    let mut url = Url::parse(&base).map_err(|err| {
        DomainError::PolicyViolation(format!("invalid Google Calendar URL: {err}"))
    })?;
    url.query_pairs_mut()
        .append_pair("timeMin", time_min)
        .append_pair("timeMax", time_max)
        .append_pair("singleEvents", "true")
        .append_pair("orderBy", "startTime");
    Ok(url.to_string())
}

/// Result of parsing an untrusted `.ics` payload inside the `mcp_class_a` sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxedIcsResult {
    pub classification: DataClassification,
    pub taint: TaintState,
    pub sandbox_profile: String,
    pub wrapped_output: String,
}

/// Parses an untrusted `.ics` payload inside the isolated `"mcp_class_a"` sandbox
/// and wraps output via Barrier 1 with the caller's per-turn nonce.
///
/// Rejects payloads exceeding `MAX_ICS_BYTES` (2 MiB) fail-closed before calling the sandbox.
pub fn parse_ics_sandboxed(
    sandbox: &dyn SandboxRunner,
    ics_bytes: &[u8],
    nonce_hex: &str,
) -> Result<SandboxedIcsResult, DomainError> {
    if ics_bytes.len() > MAX_ICS_BYTES {
        return Err(DomainError::PolicyViolation(format!(
            "ICS payload size {} exceeds MAX_ICS_BYTES ({MAX_ICS_BYTES})",
            ics_bytes.len()
        )));
    }
    let raw_out = sandbox.execute_isolated("mcp_class_a", ics_bytes)?;
    let utf8_out = String::from_utf8(raw_out).map_err(|err| {
        DomainError::PortFailure(format!("sandboxed ICS output is not valid UTF-8: {err}"))
    })?;
    let wrapped_output = wrap_untrusted_with_nonce(&utf8_out, nonce_hex)?;
    Ok(SandboxedIcsResult {
        classification: DataClassification::Terceros,
        taint: TaintState::Tainted,
        sandbox_profile: "mcp_class_a".to_owned(),
        wrapped_output,
    })
}

/// Hexagonal adapter implementing [`CalendarProvider`] over a pluggable [`CalendarHttpTransport`].
pub struct PersonalCalendarAdapter<'a, T: CalendarHttpTransport> {
    config: CalendarPackConfig,
    transport: &'a T,
}

impl<'a, T: CalendarHttpTransport> PersonalCalendarAdapter<'a, T> {
    pub fn new(config: CalendarPackConfig, transport: &'a T) -> Self {
        Self { config, transport }
    }
}

fn parse_caldav_uids(raw: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.len() >= 4 && trimmed[..4].eq_ignore_ascii_case("UID:") {
            let value = sanitize_untrusted_text(trimmed[4..].trim());
            let clean = value.trim();
            if !clean.is_empty() {
                ids.push(clean.to_owned());
            }
        }
    }
    ids
}

fn parse_google_event_ids(raw: &str) -> Result<Vec<String>, DomainError> {
    let parsed: serde_json::Value = serde_json::from_str(raw).map_err(|err| {
        DomainError::PortFailure(format!("invalid Google Calendar JSON payload: {err}"))
    })?;
    let items = parsed
        .get("items")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            DomainError::PortFailure("Google Calendar JSON missing `items` array".to_owned())
        })?;
    let mut ids = Vec::with_capacity(items.len());
    for item in items {
        if let Some(raw_id) = item.get("id").and_then(serde_json::Value::as_str) {
            let clean = sanitize_untrusted_text(raw_id.trim());
            let final_id = clean.trim();
            if !final_id.is_empty() {
                ids.push(final_id.to_owned());
            }
        }
    }
    Ok(ids)
}

impl<T: CalendarHttpTransport> CalendarProvider for PersonalCalendarAdapter<'_, T> {
    fn list_event_ids(&self, _ctx: &ScopedUserCtx) -> Result<Vec<String>, DomainError> {
        check_f1b_calendar_scope(
            self.config.personal_synthetic_only,
            self.config.is_corporate_account,
        )?;
        match &self.config.backend {
            CalendarBackend::CalDav { base_url } => {
                let (url, body) = build_caldav_report_request(
                    base_url,
                    DEFAULT_CALDAV_START_UTC,
                    DEFAULT_CALDAV_END_UTC,
                )?;
                let raw = self
                    .transport
                    .fetch_events_raw(&url, "REPORT", Some(&body))?;
                Ok(parse_caldav_uids(&raw))
            }
            CalendarBackend::GoogleCalendarByoOAuth { calendar_id } => {
                let url = build_google_events_url(
                    calendar_id,
                    DEFAULT_GOOGLE_TIME_MIN,
                    DEFAULT_GOOGLE_TIME_MAX,
                )?;
                let raw = self.transport.fetch_events_raw(&url, "GET", None)?;
                parse_google_event_ids(&raw)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuka_domain::{TenantId, UserId};
    use nuka_ports::fakes::FakeSandboxRunner;

    struct StaticTransport(String);

    impl CalendarHttpTransport for StaticTransport {
        fn fetch_events_raw(
            &self,
            _url: &str,
            _method: &str,
            _body: Option<&str>,
        ) -> Result<String, DomainError> {
            Ok(self.0.clone())
        }
    }

    fn test_ctx() -> ScopedUserCtx {
        ScopedUserCtx::new(
            TenantId::new("tnt_u").unwrap(),
            UserId::new("usr_u").unwrap(),
        )
    }

    #[test]
    fn safe_http_calendar_transport_profile_accessor_and_rejections() {
        let tx = SafeHttpCalendarTransport::new(SafeHttpProfile::PublicStrict).unwrap();
        assert_eq!(tx.profile(), SafeHttpProfile::PublicStrict);
        assert!(
            tx.fetch_events_raw("http://cal.example.test/", "GET", None)
                .is_err()
        );
        assert!(
            tx.fetch_events_raw("https://cal.example.test/", "GET", Some("body"))
                .is_err()
        );
        assert!(
            tx.fetch_events_raw("https://cal.example.test/", "REPORT", None)
                .is_err()
        );
        assert!(
            tx.fetch_events_raw("https://cal.example.test/", "DELETE", None)
                .is_err()
        );
        assert!(SafeHttpCalendarTransport::new(SafeHttpProfile::WgInternalPinned).is_err());
    }

    #[test]
    fn url_validation_rejects_credentials_fragments_and_bad_timestamps() {
        assert!(
            build_caldav_report_request(
                "https://user:pass@cal.example.test/dav/",
                "20261226T000000Z",
                "20261227T000000Z",
            )
            .is_err()
        );
        assert!(
            build_caldav_report_request(
                "https://cal.example.test/dav/#frag",
                "20261226T000000Z",
                "20261227T000000Z",
            )
            .is_err()
        );
        assert!(
            build_caldav_report_request(
                "https://cal.example.test/dav/",
                "2026-12-26",
                "20261227T000000Z",
            )
            .is_err()
        );
        assert!(
            build_caldav_report_request("   ", "20261226T000000Z", "20261227T000000Z",).is_err()
        );
        assert!(
            build_caldav_report_request("https://", "20261226T000000Z", "20261227T000000Z",)
                .is_err()
        );
        assert!(build_google_events_url("primary", "bad-ts", "2026-12-27T00:00:00Z").is_err());
        assert!(
            build_google_events_url("", "2026-12-26T00:00:00Z", "2026-12-27T00:00:00Z").is_err()
        );
        assert!(
            build_google_events_url("a/b", "2026-12-26T00:00:00Z", "2026-12-27T00:00:00Z",)
                .is_err()
        );
    }

    #[test]
    fn adapter_rejects_corporate_scope_and_malformed_google_json() {
        let tx = StaticTransport("not json".to_owned());
        let corp_cfg = CalendarPackConfig {
            backend: CalendarBackend::GoogleCalendarByoOAuth {
                calendar_id: "primary".to_owned(),
            },
            personal_synthetic_only: true,
            is_corporate_account: true,
        };
        let adapter = PersonalCalendarAdapter::new(corp_cfg, &tx);
        assert!(adapter.list_event_ids(&test_ctx()).is_err());

        let bad_json_cfg = CalendarPackConfig {
            backend: CalendarBackend::GoogleCalendarByoOAuth {
                calendar_id: "primary".to_owned(),
            },
            personal_synthetic_only: true,
            is_corporate_account: false,
        };
        assert!(
            PersonalCalendarAdapter::new(bad_json_cfg, &tx)
                .list_event_ids(&test_ctx())
                .is_err()
        );

        let missing_items = StaticTransport("{}".to_owned());
        let cfg = CalendarPackConfig {
            backend: CalendarBackend::GoogleCalendarByoOAuth {
                calendar_id: "primary".to_owned(),
            },
            personal_synthetic_only: true,
            is_corporate_account: false,
        };
        assert!(
            PersonalCalendarAdapter::new(cfg, &missing_items)
                .list_event_ids(&test_ctx())
                .is_err()
        );
    }

    #[test]
    fn parse_ics_sandboxed_rejects_non_utf8_and_short_nonce() {
        let bad_utf8 = FakeSandboxRunner::new(vec![0xff, 0xfe]);
        assert!(parse_ics_sandboxed(&bad_utf8, b"BEGIN:VCALENDAR", "aabbccddeeff0011").is_err());

        let good = FakeSandboxRunner::new(b"UID:1".to_vec());
        assert!(parse_ics_sandboxed(&good, b"BEGIN:VCALENDAR", "short").is_err());
    }

    #[test]
    fn parse_caldav_ignores_blank_and_non_uid_lines() {
        let raw = "BEGIN:VEVENT\nSUMMARY:Test\nUID:   \nuid:evt-case\nEND:VEVENT";
        assert_eq!(parse_caldav_uids(raw), vec!["evt-case".to_owned()]);
    }
}
