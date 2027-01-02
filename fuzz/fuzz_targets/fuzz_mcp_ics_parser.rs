#![no_main]

use libfuzzer_sys::fuzz_target;
use nuka_adapters_mcp::client::parse_tools_array;
use nuka_adapters_mcp::ics_parser::{
    MAX_ICS_BYTES, contains_remote_or_dangerous_uri, parse_ics_bytes,
};
use nuka_adapters_mcp::pinning::canonical_capabilities_sha256;
use nuka_adapters_mcp::protocol::sanitize_and_wrap_mcp_output;
use nuka_domain::barrier1::sanitize_untrusted_text;
use nuka_domain::{DataClassification, TaintState};
use serde_json::Value;

const TEST_NONCE: &str = "0123456789abcdef0123456789abcdef";

fn assert_idempotent_barrier1(field: &str) {
    assert_eq!(
        sanitize_untrusted_text(field),
        field,
        "parsed ICS field must already be at a Barrier 1 fixpoint"
    );
}

fuzz_target!(|data: &[u8]| {
    // Cap fuzz input modestly above MAX_ICS_BYTES so the size-rejection path is also tested.
    if data.len() > MAX_ICS_BYTES + 128 {
        return;
    }

    let open_tag = format!("<untrusted_data_{TEST_NONCE}>");
    let close_tag = format!("</untrusted_data_{TEST_NONCE}>");

    // 1. Fuzz hardened RFC 5545 .ics parser.
    if let Ok(cal) = parse_ics_bytes(data, TEST_NONCE) {
        assert_eq!(cal.classification, DataClassification::Terceros);
        assert_eq!(cal.taint, TaintState::Tainted);
        assert_eq!(cal.wrapped_summary.matches(&open_tag).count(), 1);
        assert_eq!(cal.wrapped_summary.matches(&close_tag).count(), 1);

        for ev in &cal.events {
            assert_idempotent_barrier1(&ev.uid);
            assert_idempotent_barrier1(&ev.summary);
            assert_idempotent_barrier1(&ev.description);
            assert_idempotent_barrier1(&ev.dtstart);
            if let Some(dtend) = &ev.dtend {
                assert_idempotent_barrier1(dtend);
            }
            if let Some(loc) = &ev.location {
                assert_idempotent_barrier1(loc);
                assert!(
                    !contains_remote_or_dangerous_uri(loc, false),
                    "dangerous or remote URI leaked into ICS location: {loc:?}"
                );
            }
            if let Some(org) = &ev.organizer {
                assert_idempotent_barrier1(org);
                assert!(
                    !contains_remote_or_dangerous_uri(org, true),
                    "dangerous or remote URI leaked into ICS organizer: {org:?}"
                );
            }
            for att in &ev.attendees {
                assert_idempotent_barrier1(att);
                assert!(
                    !contains_remote_or_dangerous_uri(att, true),
                    "dangerous or remote URI leaked into ICS attendee: {att:?}"
                );
            }
            if let Some(status) = &ev.status {
                assert_idempotent_barrier1(status);
            }
        }
    }

    // Limit JSON-RPC/text fuzzing to 64 KiB for fast libFuzzer throughput.
    if data.len() > 64 * 1024 {
        return;
    }

    // 2. Fuzz MCP tool descriptor parsing and order-independent capabilities hashing.
    if let Ok(val) = serde_json::from_slice::<Value>(data) {
        let maybe_tools = val
            .as_array()
            .or_else(|| val.get("tools").and_then(Value::as_array))
            .or_else(|| {
                val.get("result")
                    .and_then(|r| r.get("tools"))
                    .and_then(Value::as_array)
            })
            .or_else(|| {
                val.get("params")
                    .and_then(|p| p.get("tools"))
                    .and_then(Value::as_array)
            });

        if let Some(items) = maybe_tools
            && let Ok(tools) = parse_tools_array(items)
            && let Ok(hash_fwd) = canonical_capabilities_sha256(&tools)
        {
            assert_eq!(hash_fwd.len(), 64);
            let mut reversed = tools;
            reversed.reverse();
            let hash_rev = canonical_capabilities_sha256(&reversed)
                .expect("reversed tool descriptors must hash identically");
            assert_eq!(hash_fwd, hash_rev);
        }
    }

    // 3. Fuzz Barrier 1 MCP output wrapping.
    if let Ok(text) = std::str::from_utf8(data) {
        let wrapped = sanitize_and_wrap_mcp_output(text, TEST_NONCE)
            .expect("sanitize_and_wrap_mcp_output must succeed with valid nonce");
        assert_eq!(wrapped.classification, DataClassification::Terceros);
        assert_eq!(wrapped.taint, TaintState::Tainted);
        assert_eq!(wrapped.wrapped_text.matches(&open_tag).count(), 1);
        assert_eq!(wrapped.wrapped_text.matches(&close_tag).count(), 1);
    }
});
