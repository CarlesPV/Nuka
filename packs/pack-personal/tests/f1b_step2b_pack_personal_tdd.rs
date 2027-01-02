//! Gate 1 (TDD Red) Suite for `pack-personal` (F1B Step 2B).
//!
//! Covers:
//! - Risk classification (`L0` reads, `L1` local reminder, `L3` external invites/cancels).
//! - `SafeHttpCalendarTransport` profile gating (`PublicStrict` / `CorporateIntranetAllowlist` only).
//! - `PersonalCalendarAdapter` implementing `nuka_ports::CalendarProvider` with fake transport.
//! - Sandboxed `.ics` parsing (`<= 2 MiB`, `"mcp_class_a"`, `TERCEROS`/`TAINTED`/nonce wrap).
//! - F1B personal/synthetic scope guard until F2 EIPD.
//! - Strict HTTPS/path escaping and CRLF/injection rejection on CalDAV & Google URLs.
//!
//! Strictly deterministic: zero network calls, zero wall-clock calls, strict ASCII.

use std::sync::Mutex;

use nuka_domain::{DataClassification, DomainError, ScopedUserCtx, TaintState, TenantId, UserId};
use nuka_infra_common::http_client::SafeHttpProfile;
use nuka_ports::CalendarProvider;
use nuka_ports::fakes::FakeSandboxRunner;
use pack_personal::{
    CalendarActionKind, CalendarBackend, CalendarHttpTransport, CalendarPackConfig, MAX_ICS_BYTES,
    PACK_ID, PersonalCalendarAdapter, SafeHttpCalendarTransport, SandboxedIcsResult,
    build_caldav_report_request, build_google_events_url, check_f1b_calendar_scope,
    parse_ics_sandboxed, risk_level_for_calendar_action,
};

struct FakeCalendarTransport {
    canned_body: String,
    recorded_urls: Mutex<Vec<String>>,
}

impl FakeCalendarTransport {
    fn new(canned_body: impl Into<String>) -> Self {
        Self {
            canned_body: canned_body.into(),
            recorded_urls: Mutex::new(Vec::new()),
        }
    }

    fn urls(&self) -> Vec<String> {
        self.recorded_urls
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl CalendarHttpTransport for FakeCalendarTransport {
    fn fetch_events_raw(
        &self,
        url: &str,
        _method: &str,
        _body: Option<&str>,
    ) -> Result<String, DomainError> {
        if let Ok(mut guard) = self.recorded_urls.lock() {
            guard.push(url.to_owned());
        }
        Ok(self.canned_body.clone())
    }
}

fn scoped_ctx() -> ScopedUserCtx {
    ScopedUserCtx::new(
        TenantId::new("tnt_cal_1").unwrap(),
        UserId::new("usr_cal_1").unwrap(),
    )
}

#[test]
fn pack_id_and_action_risk_levels_are_authoritative() {
    assert_eq!(PACK_ID, "pack-personal");
    assert_eq!(MAX_ICS_BYTES, 2 * 1024 * 1024);

    assert_eq!(
        risk_level_for_calendar_action(CalendarActionKind::ReadEvents),
        nuka_domain::RiskLevel::L0
    );
    assert_eq!(
        risk_level_for_calendar_action(CalendarActionKind::CheckConflicts),
        nuka_domain::RiskLevel::L0
    );
    assert_eq!(
        risk_level_for_calendar_action(CalendarActionKind::ProposeLocalReminder),
        nuka_domain::RiskLevel::L1
    );
    assert_eq!(
        risk_level_for_calendar_action(CalendarActionKind::SendExternalInvite),
        nuka_domain::RiskLevel::L3
    );
    assert_eq!(
        risk_level_for_calendar_action(CalendarActionKind::CancelExternalEvent),
        nuka_domain::RiskLevel::L3
    );
}

#[test]
fn safe_http_calendar_transport_accepts_only_public_and_corporate_profiles() {
    assert!(SafeHttpCalendarTransport::new(SafeHttpProfile::PublicStrict).is_ok());
    assert!(SafeHttpCalendarTransport::new(SafeHttpProfile::CorporateIntranetAllowlist).is_ok());

    assert!(SafeHttpCalendarTransport::new(SafeHttpProfile::LoopbackSearxng).is_err());
    assert!(SafeHttpCalendarTransport::new(SafeHttpProfile::LanHa).is_err());
    assert!(SafeHttpCalendarTransport::new(SafeHttpProfile::LoopbackQdrant).is_err());
}

#[test]
fn adapter_lists_event_ids_deterministically_for_caldav_and_google() {
    let caldav_body = concat!(
        "BEGIN:VCALENDAR\r\n",
        "BEGIN:VEVENT\r\nUID:caldav-evt-1\r\nSUMMARY:A\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:caldav-evt-2\r\nSUMMARY:B\r\nEND:VEVENT\r\n",
        "END:VCALENDAR\r\n",
    );
    let caldav_tx = FakeCalendarTransport::new(caldav_body);
    let caldav_cfg = CalendarPackConfig {
        backend: CalendarBackend::CalDav {
            base_url: "https://cal.example.test/dav/user/".to_owned(),
        },
        personal_synthetic_only: true,
        is_corporate_account: false,
    };
    let adapter = PersonalCalendarAdapter::new(caldav_cfg, &caldav_tx);
    let ids = adapter
        .list_event_ids(&scoped_ctx())
        .expect("list caldav ids");
    assert_eq!(
        ids,
        vec!["caldav-evt-1".to_owned(), "caldav-evt-2".to_owned()]
    );
    assert_eq!(caldav_tx.urls().len(), 1);

    let google_body = r#"{"items":[{"id":"gcal-10"},{"id":"gcal-20"}]}"#;
    let google_tx = FakeCalendarTransport::new(google_body);
    let google_cfg = CalendarPackConfig {
        backend: CalendarBackend::GoogleCalendarByoOAuth {
            calendar_id: "primary".to_owned(),
        },
        personal_synthetic_only: true,
        is_corporate_account: false,
    };
    let g_adapter = PersonalCalendarAdapter::new(google_cfg, &google_tx);
    let g_ids = g_adapter
        .list_event_ids(&scoped_ctx())
        .expect("list google ids");
    assert_eq!(g_ids, vec!["gcal-10".to_owned(), "gcal-20".to_owned()]);
    assert_eq!(google_tx.urls().len(), 1);
}

#[test]
fn parse_ics_sandboxed_enforces_size_cap_profile_and_barrier1() {
    let sandbox = FakeSandboxRunner::new(b"UID:evt-1\nSUMMARY:Demo <think>secret</think>".to_vec());
    let res: SandboxedIcsResult = parse_ics_sandboxed(
        &sandbox,
        b"BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n",
        "aabbccddeeff0011",
    )
    .expect("sandboxed ics parse ok");
    assert_eq!(res.classification, DataClassification::Terceros);
    assert_eq!(res.taint, TaintState::Tainted);
    assert_eq!(res.sandbox_profile, "mcp_class_a");
    assert!(
        res.wrapped_output
            .contains("<untrusted_data_aabbccddeeff0011>")
    );
    assert!(!res.wrapped_output.contains("secret"));

    // Payload > 2 MiB fails closed before invoking sandbox
    let oversized = vec![b'X'; MAX_ICS_BYTES + 1];
    assert!(parse_ics_sandboxed(&sandbox, &oversized, "aabbccddeeff0011").is_err());
}

#[test]
fn f1b_calendar_scope_blocks_corporate_until_f2_eipd() {
    assert!(check_f1b_calendar_scope(true, false).is_ok());
    assert!(check_f1b_calendar_scope(false, true).is_ok());
    assert!(check_f1b_calendar_scope(true, true).is_err());
}

#[test]
fn url_builders_enforce_https_and_reject_crlf_or_injection() {
    let (cal_url, cal_body) = build_caldav_report_request(
        "https://cal.example.test/dav/user/",
        "20261226T000000Z",
        "20261227T000000Z",
    )
    .expect("valid caldav report request");
    assert!(cal_url.starts_with("https://"));
    assert!(cal_body.contains("20261226T000000Z"));

    // Non-HTTPS and CRLF rejected
    assert!(
        build_caldav_report_request(
            "http://cal.example.test/dav/",
            "20261226T000000Z",
            "20261227T000000Z",
        )
        .is_err()
    );
    assert!(
        build_caldav_report_request(
            "https://cal.example.test/dav/",
            "20261226T000000Z\r\nX-Inject: 1",
            "20261227T000000Z",
        )
        .is_err()
    );

    let g_url = build_google_events_url("primary", "2026-12-26T00:00:00Z", "2026-12-27T00:00:00Z")
        .expect("valid google events url");
    assert!(g_url.starts_with("https://www.googleapis.com/calendar/v3/calendars/"));

    // Path traversal / CRLF in calendar_id rejected
    assert!(
        build_google_events_url(
            "../other\r\nHeader:x",
            "2026-12-26T00:00:00Z",
            "2026-12-27T00:00:00Z",
        )
        .is_err()
    );
}
