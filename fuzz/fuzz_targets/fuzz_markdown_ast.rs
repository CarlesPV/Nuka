#![no_main]

use libfuzzer_sys::fuzz_target;
use nuka_domain::markdown_ast::{MarkdownWarning, sanitize_markdown_ast};
use pulldown_cmark::{Event, Options, Parser, Tag};

const BLOCKED_SCHEMES: &[&str] = &[
    "//",
    "javascript:",
    "data:",
    "vbscript:",
    "file:",
    "intent:",
    "content:",
    "ms-msdt:",
    "ftp:",
    "blob:",
    "tel:",
    "sms:",
];

fn hex_val(b: u8) -> Option<u8> {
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
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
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

fn has_oversized_mailto_body(lower_uri: &str) -> bool {
    let Some(rest) = lower_uri.strip_prefix("mailto:") else {
        return false;
    };
    let Some((_, query)) = rest.split_once('?') else {
        return false;
    };
    let mut total_body_bytes = 0usize;
    for pair in query.split(['&', ';']) {
        if let Some((k, v)) = pair.split_once('=') {
            let decoded_key = percent_decode_lossy(k).trim().to_ascii_lowercase();
            if decoded_key == "body" {
                let decoded_val = percent_decode_lossy(v);
                total_body_bytes = total_body_bytes.saturating_add(decoded_val.len().max(v.len()));
                if total_body_bytes >= 256 {
                    return true;
                }
            }
        }
    }
    false
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let sanitized = sanitize_markdown_ast(text);

    // Re-parse the sanitized Markdown output to guarantee zero second-order injection.
    let parser = Parser::new_ext(&sanitized.markdown, Options::ENABLE_STRIKETHROUGH);
    for event in parser {
        match event {
            Event::Html(h) | Event::InlineHtml(h) => {
                panic!("sanitized Markdown re-parsed as raw HTML: {h:?}");
            }
            Event::Start(Tag::Image { dest_url, .. }) => {
                panic!("sanitized Markdown re-parsed with image node: {dest_url:?}");
            }
            Event::Start(Tag::Link { dest_url, .. }) => {
                let cleaned: String = dest_url.chars().filter(|ch| !ch.is_control()).collect();
                let lower = cleaned.trim().to_ascii_lowercase();
                for scheme in BLOCKED_SCHEMES {
                    assert!(
                        !lower.starts_with(scheme),
                        "sanitized Markdown re-parsed with dangerous link scheme {scheme:?}: {dest_url:?}"
                    );
                }
                assert!(
                    !has_oversized_mailto_body(&lower),
                    "sanitized Markdown re-parsed with oversized mailto body (>= 256 B): {dest_url:?}"
                );
            }
            _ => {}
        }
    }

    // Re-sanitizing already sanitized Markdown must emit zero blocking security warnings.
    let resanitized = sanitize_markdown_ast(&sanitized.markdown);
    for w in &resanitized.warnings {
        assert!(
            !matches!(
                w,
                MarkdownWarning::RawHtmlStripped
                    | MarkdownWarning::RemoteImageStripped(_)
                    | MarkdownWarning::DangerousUriBlocked(_)
            ),
            "re-sanitizing Markdown emitted unexpected security warning: {w:?}"
        );
    }
});
