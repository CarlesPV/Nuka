//! Hardened RFC 5545 `.ics` parser for Class A MCP (`nuka-mcp-ics`).
//! Enforces 2 MiB max payload, unfolds lines, strips all remote/dangerous URIs
//! with zero auto-fetch, sanitizes every text field with Barrier 1, and labels
//! all output `TERCEROS` / `Tainted`.

use nuka_domain::barrier1::{sanitize_untrusted_text, wrap_untrusted_with_nonce};
use nuka_domain::{DataClassification, TaintState};
use serde::{Deserialize, Serialize};

use crate::pinning::McpError;

/// Maximum permitted raw `.ics` payload size (`2 MiB`).
pub const MAX_ICS_BYTES: usize = 2 * 1024 * 1024;

/// Maximum permitted number of `VEVENT` blocks per calendar payload.
const MAX_VEVENTS: usize = 10_000;

/// Maximum length of a `TZID` parameter value.
const MAX_TZID_LEN: usize = 64;

/// Structured RFC 5545 `RRULE` representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedRrule {
    pub freq: String,
    pub interval: Option<u32>,
    pub count: Option<u32>,
    pub until: Option<String>,
    pub by_day: Vec<String>,
    pub by_month_day: Vec<i32>,
    pub by_month: Vec<u32>,
}

/// Sanitized single `VEVENT` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedIcsEvent {
    pub uid: String,
    pub summary: String,
    pub description: String,
    pub location: Option<String>,
    pub dtstart: String,
    pub dtend: Option<String>,
    pub dtstart_tzid: Option<String>,
    pub rrule: Option<ParsedRrule>,
    pub organizer: Option<String>,
    pub attendees: Vec<String>,
    pub status: Option<String>,
}

/// Sanitized parsed `.ics` calendar output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedIcsCalendar {
    pub events: Vec<ParsedIcsEvent>,
    pub classification: DataClassification,
    pub taint: TaintState,
    pub stripped_remote_uris: usize,
    pub wrapped_summary: String,
}

/// Parses raw RFC 5545 `.ics` bytes with strict size, URI, TZID, and Barrier 1 hardening.
pub fn parse_ics_bytes(bytes: &[u8], nonce_hex: &str) -> Result<ParsedIcsCalendar, McpError> {
    if bytes.len() > MAX_ICS_BYTES {
        return Err(McpError::InvalidIcs(format!(
            "ICS payload exceeds {MAX_ICS_BYTES} byte limit"
        )));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|e| McpError::InvalidIcs(format!("ICS payload is not valid UTF-8: {e}")))?;

    let unfolded = unfold_rfc5545_lines(text);
    let mut events = Vec::new();
    let mut stripped_remote_uris = 0usize;
    let mut current: Option<EventBuilder> = None;

    for line in unfolded {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            continue;
        }
        let upper = trimmed.to_ascii_uppercase();
        if upper == "BEGIN:VEVENT" {
            if events.len() >= MAX_VEVENTS {
                return Err(McpError::InvalidIcs(format!(
                    "ICS payload exceeds {MAX_VEVENTS} event limit"
                )));
            }
            current = Some(EventBuilder::default());
            continue;
        }
        if upper == "END:VEVENT" {
            if let Some(builder) = current.take() {
                events.push(builder.finish());
            }
            continue;
        }

        let Some((name, params, raw_value)) = split_content_line(trimmed) else {
            continue;
        };

        if is_remote_uri_property(&name) {
            stripped_remote_uris = stripped_remote_uris.saturating_add(1);
            continue;
        }

        let Some(builder) = current.as_mut() else {
            continue;
        };

        match name.as_str() {
            "UID" => {
                builder.uid = sanitize_ics_text(raw_value);
            }
            "SUMMARY" => {
                builder.summary = sanitize_ics_text(raw_value);
            }
            "DESCRIPTION" => {
                builder.description = sanitize_ics_text(raw_value);
            }
            "LOCATION" => {
                if contains_remote_or_dangerous_uri(raw_value, false) {
                    stripped_remote_uris = stripped_remote_uris.saturating_add(1);
                } else {
                    let clean = sanitize_ics_text(raw_value);
                    if !clean.is_empty() {
                        builder.location = Some(clean);
                    }
                }
            }
            "DTSTART" => {
                if let Some(tzid) = extract_param(params, "TZID")
                    && let Some(valid_tzid) = sanitize_tzid(tzid)
                {
                    builder.dtstart_tzid = Some(valid_tzid);
                }
                builder.dtstart = sanitize_ics_text(raw_value);
            }
            "DTEND" => {
                builder.dtend = Some(sanitize_ics_text(raw_value));
            }
            "RRULE" => {
                builder.rrule = parse_rrule(raw_value);
            }
            "ORGANIZER" => {
                if contains_remote_or_dangerous_uri(raw_value, true) {
                    stripped_remote_uris = stripped_remote_uris.saturating_add(1);
                } else {
                    let clean = sanitize_ics_text(raw_value);
                    if !clean.is_empty() {
                        builder.organizer = Some(clean);
                    }
                }
            }
            "ATTENDEE" => {
                if contains_remote_or_dangerous_uri(raw_value, true) {
                    stripped_remote_uris = stripped_remote_uris.saturating_add(1);
                } else {
                    let clean = sanitize_ics_text(raw_value);
                    if !clean.is_empty() {
                        builder.attendees.push(clean);
                    }
                }
            }
            "STATUS" => {
                let clean = sanitize_ics_text(raw_value);
                if !clean.is_empty() {
                    builder.status = Some(clean);
                }
            }
            _ => {}
        }
    }

    let summary_text = if events.is_empty() {
        "0 calendar events".to_owned()
    } else {
        let titles: Vec<&str> = events.iter().take(10).map(|e| e.summary.as_str()).collect();
        format!("{} calendar event(s): {}", events.len(), titles.join("; "))
    };
    let wrapped_summary = wrap_untrusted_with_nonce(&summary_text, nonce_hex)?;

    Ok(ParsedIcsCalendar {
        events,
        classification: DataClassification::Terceros,
        taint: TaintState::Tainted,
        stripped_remote_uris,
        wrapped_summary,
    })
}

#[derive(Default)]
struct EventBuilder {
    uid: String,
    summary: String,
    description: String,
    location: Option<String>,
    dtstart: String,
    dtend: Option<String>,
    dtstart_tzid: Option<String>,
    rrule: Option<ParsedRrule>,
    organizer: Option<String>,
    attendees: Vec<String>,
    status: Option<String>,
}

impl EventBuilder {
    fn finish(self) -> ParsedIcsEvent {
        ParsedIcsEvent {
            uid: self.uid,
            summary: self.summary,
            description: self.description,
            location: self.location,
            dtstart: self.dtstart,
            dtend: self.dtend,
            dtstart_tzid: self.dtstart_tzid,
            rrule: self.rrule,
            organizer: self.organizer,
            attendees: self.attendees,
            status: self.status,
        }
    }
}

/// Unfolds RFC 5545 folded lines (`\r\n ` / `\r\n\t` / `\n ` / `\n\t`).
fn unfold_rfc5545_lines(input: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw_line in input.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(rest) = line.strip_prefix(' ').or_else(|| line.strip_prefix('\t')) {
            if let Some(prev) = lines.last_mut() {
                prev.push_str(rest);
            } else {
                lines.push(rest.to_owned());
            }
        } else {
            lines.push(line.to_owned());
        }
    }
    lines
}

/// Splits a content line into `(UPPERCASE_NAME, raw_params, value)`.
fn split_content_line(line: &str) -> Option<(String, &str, &str)> {
    let mut in_quotes = false;
    let mut colon_idx = None;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => {
                colon_idx = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let idx = colon_idx?;
    let head = &line[..idx];
    let value = &line[idx + 1..];
    let (name, params) = match head.split_once(';') {
        Some((n, p)) => (n.trim().to_ascii_uppercase(), p),
        None => (head.trim().to_ascii_uppercase(), ""),
    };
    if name.is_empty() {
        return None;
    }
    Some((name, params, value))
}

fn is_remote_uri_property(upper_name: &str) -> bool {
    matches!(upper_name, "ATTACH" | "URL" | "IMAGE")
        || (upper_name.starts_with("X-") && upper_name.ends_with("-URL"))
}

fn extract_param<'a>(params: &'a str, target_upper: &str) -> Option<&'a str> {
    for part in params.split(';') {
        if let Some((k, v)) = part.split_once('=')
            && k.trim().eq_ignore_ascii_case(target_upper)
        {
            return Some(v.trim().trim_matches('"'));
        }
    }
    None
}

fn sanitize_tzid(raw: &str) -> Option<String> {
    let clean = sanitize_untrusted_text(raw);
    let trimmed = clean.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TZID_LEN || trimmed.contains("..") {
        return None;
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/' | b'+' | b'-' | b'.'))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn unescape_rfc5545_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n' | 'N') => out.push('\n'),
                Some(',') => out.push(','),
                Some(';') => out.push(';'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn sanitize_ics_text(raw: &str) -> String {
    let unescaped = unescape_rfc5545_text(raw);
    sanitize_untrusted_text(&unescaped)
}

/// Checks whether a URI-bearing property value contains any remote or dangerous scheme.
/// Mirrors `nuka_domain::markdown_ast::is_dangerous_uri` plus remote network schemes
/// (`http:`, `https:`), detecting schemes at the start or immediately after any
/// non-alphanumeric delimiter (e.g. `Room(javascript:alert(1))`). When `allow_short_mailto`
/// is true (for `ORGANIZER`/`ATTENDEE`), short `mailto:` addresses without oversized `body=`
/// are allowed.
pub fn contains_remote_or_dangerous_uri(raw: &str, allow_short_mailto: bool) -> bool {
    let unescaped = unescape_rfc5545_text(raw);
    let normalized = sanitize_untrusted_text(&unescaped);
    let compact: String = normalized.chars().filter(|ch| !ch.is_control()).collect();
    let trimmed = compact.trim();
    let lower = trimmed.to_ascii_lowercase();

    if lower.contains("//") {
        return true;
    }

    const BLOCKED_SCHEMES: &[&str] = &[
        "http:",
        "https:",
        "ftp:",
        "javascript:",
        "data:",
        "vbscript:",
        "file:",
        "intent:",
        "content:",
        "ms-msdt:",
        "blob:",
        "tel:",
        "sms:",
    ];

    if BLOCKED_SCHEMES
        .iter()
        .any(|s| has_scheme_after_delimiter(&lower, s))
    {
        return true;
    }

    if let Some(mailto_pos) = find_scheme_after_delimiter(&lower, "mailto:") {
        if !allow_short_mailto {
            return true;
        }
        let mut search_from = mailto_pos;
        while let Some(rel) = find_scheme_after_delimiter(&lower[search_from..], "mailto:") {
            let start = search_from + rel + "mailto:".len();
            let rest = &lower[start..];
            if has_oversized_mailto_body(rest) {
                return true;
            }
            search_from = start;
        }
    }

    false
}

fn find_scheme_after_delimiter(lower: &str, scheme: &str) -> Option<usize> {
    let mut offset = 0;
    while let Some(rel) = lower[offset..].find(scheme) {
        let pos = offset + rel;
        let valid_boundary = if pos == 0 {
            true
        } else {
            lower[..pos]
                .chars()
                .next_back()
                .is_none_or(|prev| !prev.is_ascii_alphanumeric())
        };
        if valid_boundary {
            return Some(pos);
        }
        offset = pos + scheme.len();
    }
    None
}

fn has_scheme_after_delimiter(lower: &str, scheme: &str) -> bool {
    find_scheme_after_delimiter(lower, scheme).is_some()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn has_oversized_mailto_body(rest: &str) -> bool {
    let Some((_, query)) = rest.split_once('?') else {
        return false;
    };
    let mut body_len = 0usize;
    for pair in query.split(['&', ';']) {
        if let Some((k, v)) = pair.split_once('=') {
            let decoded_key = percent_decode_lossy(k).trim().to_ascii_lowercase();
            if decoded_key == "body" {
                let decoded_val = percent_decode_lossy(v);
                body_len = body_len.saturating_add(decoded_val.len().max(v.len()));
                if body_len >= 256 {
                    return true;
                }
            }
        }
    }
    false
}

fn parse_rrule(raw: &str) -> Option<ParsedRrule> {
    let clean = sanitize_untrusted_text(raw);
    let mut freq: Option<String> = None;
    let mut interval = None;
    let mut count = None;
    let mut until = None;
    let mut by_day = Vec::new();
    let mut by_month_day = Vec::new();
    let mut by_month = Vec::new();

    for part in clean.split(';') {
        let Some((key, val)) = part.split_once('=') else {
            continue;
        };
        let key_upper = key.trim().to_ascii_uppercase();
        let val_trimmed = val.trim();
        match key_upper.as_str() {
            "FREQ" => {
                let candidate = val_trimmed.to_ascii_uppercase();
                if matches!(
                    candidate.as_str(),
                    "SECONDLY" | "MINUTELY" | "HOURLY" | "DAILY" | "WEEKLY" | "MONTHLY" | "YEARLY"
                ) {
                    freq = Some(candidate);
                }
            }
            "INTERVAL" => {
                interval = val_trimmed.parse::<u32>().ok();
            }
            "COUNT" => {
                count = val_trimmed.parse::<u32>().ok();
            }
            "UNTIL" => {
                let clean_until = sanitize_untrusted_text(val_trimmed);
                if !clean_until.is_empty() {
                    until = Some(clean_until);
                }
            }
            "BYDAY" => {
                by_day = val_trimmed
                    .split(',')
                    .map(|s| sanitize_untrusted_text(s.trim()).to_ascii_uppercase())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            "BYMONTHDAY" => {
                by_month_day = val_trimmed
                    .split(',')
                    .filter_map(|s| s.trim().parse::<i32>().ok())
                    .collect();
            }
            "BYMONTH" => {
                by_month = val_trimmed
                    .split(',')
                    .filter_map(|s| s.trim().parse::<u32>().ok())
                    .collect();
            }
            _ => {}
        }
    }

    Some(ParsedRrule {
        freq: freq?,
        interval,
        count,
        until,
        by_day,
        by_month_day,
        by_month,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_delimited_dangerous_schemes_and_mid_string_mailto() {
        let ics = concat!(
            "BEGIN:VCALENDAR\r\n",
            "BEGIN:VEVENT\r\n",
            "UID:sec05-1\r\n",
            "SUMMARY:Meeting\r\n",
            "DTSTART:20261226T100000Z\r\n",
            "LOCATION:Room(javascript:alert(1))\r\n",
            "ORGANIZER:CN=Alice:mailto:alice@example.com\r\n",
            "END:VEVENT\r\n",
            "BEGIN:VEVENT\r\n",
            "UID:sec05-2\r\n",
            "SUMMARY:Meeting 2\r\n",
            "DTSTART:20261226T110000Z\r\n",
            "LOCATION:Desk mailto:bob@example.com\r\n",
            "END:VEVENT\r\n",
            "END:VCALENDAR\r\n",
        );
        let parsed = parse_ics_bytes(ics.as_bytes(), "0123456789abcdef").expect("parse");
        assert_eq!(parsed.events.len(), 2);
        assert!(parsed.events[0].location.is_none());
        assert_eq!(
            parsed.events[0].organizer.as_deref(),
            Some("CN=Alice:mailto:alice@example.com")
        );
        assert!(parsed.events[1].location.is_none());
        assert!(parsed.stripped_remote_uris >= 2);

        // Delimiter-prefixed schemes and oversized mid-string mailto body
        assert!(contains_remote_or_dangerous_uri(
            "Room(javascript:alert(1))",
            false
        ));
        assert!(contains_remote_or_dangerous_uri(
            "Room[https://evil.invalid/x]",
            false
        ));
        assert!(contains_remote_or_dangerous_uri(
            "a;data:text/html,<script>",
            false
        ));
        assert!(contains_remote_or_dangerous_uri(
            "foo:vbscript:msgbox(1)",
            false
        ));
        assert!(contains_remote_or_dangerous_uri(
            "Room(mailto:a@b.test)",
            false
        ));
        assert!(contains_remote_or_dangerous_uri("x//evil.invalid/p", false));
        let long_body = "a".repeat(260);
        assert!(contains_remote_or_dangerous_uri(
            &format!("CN=Bob:mailto:bob@example.com?%62ody={long_body}"),
            true
        ));
    }
}
