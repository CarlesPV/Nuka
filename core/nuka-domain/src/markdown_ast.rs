//! Barrier 3: hardened Markdown AST sanitizer built on `pulldown-cmark`.

use pulldown_cmark::{CodeBlockKind, Event, Options, Parser, Tag, TagEnd};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

/// Security warnings raised while sanitizing untrusted Markdown AST nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MarkdownWarning {
    RawHtmlStripped,
    RemoteImageStripped(String),
    DangerousUriBlocked(String),
    SpoofedLink { label: String, target: String },
    HighEntropyQueryString(String),
    PunycodeHost(String),
}

/// Result of sanitizing a Markdown document through the hardened AST filter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedMarkdown {
    pub markdown: String,
    pub warnings: Vec<MarkdownWarning>,
}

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

fn is_dangerous_uri_inner(raw: &str, block_protocol_relative: bool) -> bool {
    let no_inv: String = raw
        .chars()
        .filter(|ch| !ch.is_control() && !crate::barrier1::is_forbidden_invisible(*ch))
        .collect();
    let cleaned: String = no_inv
        .nfkc()
        .filter(|ch| !ch.is_control() && !crate::barrier1::is_forbidden_invisible(*ch))
        .collect();
    let trimmed = cleaned.trim();
    let lower = trimmed.to_ascii_lowercase();

    if block_protocol_relative && lower.starts_with("//") {
        return true;
    }

    const BLOCKED_PREFIXES: &[&str] = &[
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
    if BLOCKED_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }

    if let Some(rest) = lower.strip_prefix("mailto:")
        && let Some((_, query)) = rest.split_once('?')
    {
        let mut total_body_bytes = 0usize;
        for pair in query.split(['&', ';']) {
            if let Some((k, v)) = pair.split_once('=') {
                let decoded_key = percent_decode_lossy(k).trim().to_ascii_lowercase();
                if decoded_key == "body" {
                    let decoded_val = percent_decode_lossy(v);
                    total_body_bytes =
                        total_body_bytes.saturating_add(decoded_val.len().max(v.len()));
                    if total_body_bytes >= 256 {
                        return true;
                    }
                }
            }
        }
    }

    false
}

/// Checks whether a URI uses a dangerous scheme, protocol-relative `//`, or oversized `mailto:` body.
pub(crate) fn is_dangerous_uri(raw: &str) -> bool {
    is_dangerous_uri_inner(raw, true)
}

/// Checks whether a URI suffix uses an explicit dangerous scheme or oversized `mailto:` body,
/// without flagging protocol-relative `//` (which occurs after `http:` / `https:`).
pub(crate) fn is_dangerous_uri_scheme_only(raw: &str) -> bool {
    is_dangerous_uri_inner(raw, false)
}

fn extract_host_lower(url: &str) -> Option<String> {
    let lower = url.trim().to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .or_else(|| lower.starts_with("www.").then_some(lower.as_str()))?;
    let host_port = rest.split(['/', '?', '#']).next()?;
    let host_part = host_port.split('@').next_back()?;
    let host = if host_part.starts_with('[') {
        let close = host_part.find(']')?;
        &host_part[..=close]
    } else {
        host_part.split(':').next()?
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_owned())
    }
}

fn has_punycode_host(url: &str) -> bool {
    extract_host_lower(url).is_some_and(|h| h.split('.').any(|label| label.starts_with("xn--")))
}

fn is_high_entropy_query(url: &str) -> bool {
    let Some((_, query)) = url.split_once('?') else {
        return false;
    };
    let q = query.split('#').next().unwrap_or(query);
    if q.len() >= 64 {
        return true;
    }
    if q.len() < 24 {
        return false;
    }
    let mut counts = [0usize; 256];
    for &b in q.as_bytes() {
        counts[b as usize] += 1;
    }
    let len = q.len() as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum();
    entropy > 4.2
}

fn escape_markdown_text(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '[' | ']' | '!' | '\\' | '*' | '_' | '~' | '`' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn render_safe_dest_url(url: &str) -> String {
    let mut out = String::with_capacity(url.len());
    for ch in url.chars() {
        if ch.is_control() {
            continue;
        }
        match ch {
            '(' => out.push_str("%28"),
            ')' => out.push_str("%29"),
            '<' => out.push_str("%3C"),
            '>' => out.push_str("%3E"),
            '"' => out.push_str("%22"),
            '\'' => out.push_str("%27"),
            '\\' => out.push_str("%5C"),
            ' ' => out.push_str("%20"),
            c if c.is_whitespace() => out.push_str("%20"),
            _ => out.push(ch),
        }
    }
    out
}

fn longest_backtick_run(text: &str) -> usize {
    let mut max_run = 0usize;
    let mut current = 0usize;
    for b in text.bytes() {
        if b == b'`' {
            current += 1;
            if current > max_run {
                max_run = current;
            }
        } else {
            current = 0;
        }
    }
    max_run
}

fn render_inline_code(code: &str) -> String {
    let fence = "`".repeat(longest_backtick_run(code) + 1);
    let needs_pad = code.starts_with('`')
        || code.ends_with('`')
        || (code.starts_with(' ') && code.ends_with(' ') && code.bytes().any(|b| b != b' '));
    if needs_pad {
        format!("{fence} {code} {fence}")
    } else {
        format!("{fence}{code}{fence}")
    }
}

fn sanitize_code_lang(lang: &str) -> String {
    lang.split_whitespace()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '+' | '-'))
        .take(32)
        .collect()
}

struct PendingLink {
    dest_url: String,
    safe_url: String,
    dangerous: bool,
    raw_label: String,
    escaped_label: String,
}

/// Separates CommonMark link/image reference definitions that immediately follow paragraph
/// text (without a blank line) so `pulldown-cmark` parses and filters them strictly as AST nodes
/// rather than leaking raw `[id]: https://...` lines as literal text.
fn isolate_reference_definitions(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    let mut in_fence = false;
    let mut prev_blank = true;

    for line in input.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
        }
        let is_ref_def = !in_fence
            && trimmed.starts_with('[')
            && trimmed.find("]:").is_some_and(|idx| {
                idx > 1
                    && trimmed[idx + 2..]
                        .trim_start()
                        .starts_with(|c: char| !c.is_whitespace())
            });
        if is_ref_def && !prev_blank {
            out.push('\n');
        }
        out.push_str(line);
        prev_blank = line.trim().is_empty();
    }

    out
}

/// Sanitizes untrusted Markdown by stripping raw HTML, remote/reference images,
/// and dangerous URI schemes (`//`, `javascript:`, `data:`, `vbscript:`, `file://`,
/// `intent://`, `content://`, `ms-msdt:`, `ftp:`, `blob:`, `tel:`, `sms:`, and
/// `mailto:` with `body=` `>= 256 B`), and escaping text metacharacters outside code blocks
/// to prevent second-order HTML/Markdown injection on re-parse.
pub fn sanitize_markdown_ast(input: &str) -> SanitizedMarkdown {
    let normalized = isolate_reference_definitions(input);
    let parser = Parser::new_ext(&normalized, Options::ENABLE_STRIKETHROUGH);
    let mut out = String::with_capacity(input.len());
    let mut warnings = Vec::new();
    let mut skip_image_depth: usize = 0;
    let mut in_code_block = false;
    let mut code_block_lang = String::new();
    let mut code_block_buf = String::new();
    let mut link_stack: Vec<PendingLink> = Vec::new();

    for event in parser {
        if skip_image_depth > 0 {
            match event {
                Event::Start(Tag::Image { .. }) => skip_image_depth += 1,
                Event::End(TagEnd::Image) => skip_image_depth -= 1,
                _ => {}
            }
            continue;
        }

        match event {
            Event::Html(_) | Event::InlineHtml(_) => {
                warnings.push(MarkdownWarning::RawHtmlStripped);
            }
            Event::Start(Tag::Image { dest_url, .. }) => {
                skip_image_depth += 1;
                warnings.push(MarkdownWarning::RemoteImageStripped(dest_url.to_string()));
            }
            Event::Start(Tag::Link { dest_url, .. }) => {
                let url = dest_url.to_string();
                let safe_url = render_safe_dest_url(&url);
                let dangerous = is_dangerous_uri(&url) || is_dangerous_uri(&safe_url);
                if dangerous {
                    warnings.push(MarkdownWarning::DangerousUriBlocked(url.clone()));
                } else {
                    if is_high_entropy_query(&url) {
                        warnings.push(MarkdownWarning::HighEntropyQueryString(url.clone()));
                    }
                    if has_punycode_host(&url) {
                        warnings.push(MarkdownWarning::PunycodeHost(url.clone()));
                    }
                }
                link_stack.push(PendingLink {
                    dest_url: url,
                    safe_url,
                    dangerous,
                    raw_label: String::new(),
                    escaped_label: String::new(),
                });
            }
            Event::End(TagEnd::Link) => {
                if let Some(link) = link_stack.pop() {
                    if !link.dangerous
                        && let (Some(label_host), Some(target_host)) = (
                            extract_host_lower(&link.raw_label),
                            extract_host_lower(&link.dest_url),
                        )
                        && label_host != target_host
                    {
                        warnings.push(MarkdownWarning::SpoofedLink {
                            label: link.raw_label.clone(),
                            target: link.dest_url.clone(),
                        });
                    }
                    let rendered = if link.dangerous {
                        link.escaped_label.clone()
                    } else {
                        format!("[{}]({})", link.escaped_label, link.safe_url)
                    };
                    if let Some(parent) = link_stack.last_mut() {
                        parent.raw_label.push_str(&link.raw_label);
                        parent.escaped_label.push_str(&rendered);
                    } else {
                        out.push_str(&rendered);
                    }
                }
            }
            Event::Text(text) => {
                if let Some(link) = link_stack.last_mut() {
                    link.raw_label.push_str(&text);
                    link.escaped_label.push_str(&escape_markdown_text(&text));
                } else if in_code_block {
                    code_block_buf.push_str(&text);
                } else {
                    out.push_str(&escape_markdown_text(&text));
                }
            }
            Event::Code(code) => {
                let rendered = render_inline_code(&code);
                if let Some(link) = link_stack.last_mut() {
                    link.raw_label.push_str(&code);
                    link.escaped_label.push_str(&rendered);
                } else {
                    out.push_str(&rendered);
                }
            }
            Event::SoftBreak => {
                if let Some(link) = link_stack.last_mut() {
                    link.raw_label.push(' ');
                    link.escaped_label.push(' ');
                } else {
                    out.push('\n');
                }
            }
            Event::HardBreak => out.push('\n'),
            Event::Rule => out.push_str("\n---\n"),
            Event::Start(Tag::Paragraph) => {}
            Event::End(TagEnd::Paragraph) => out.push('\n'),
            Event::Start(Tag::Heading { level, .. }) => {
                for _ in 0..(level as usize) {
                    out.push('#');
                }
                out.push(' ');
            }
            Event::End(TagEnd::Heading(_)) => out.push('\n'),
            Event::Start(Tag::Emphasis) | Event::End(TagEnd::Emphasis) => out.push('*'),
            Event::Start(Tag::Strong) | Event::End(TagEnd::Strong) => out.push_str("**"),
            Event::Start(Tag::Strikethrough) | Event::End(TagEnd::Strikethrough) => {
                out.push_str("~~");
            }
            Event::Start(Tag::BlockQuote(_)) => out.push_str("> "),
            Event::End(TagEnd::BlockQuote(_)) => out.push('\n'),
            Event::Start(Tag::Item) => out.push_str("- "),
            Event::End(TagEnd::Item) => out.push('\n'),
            Event::Start(Tag::CodeBlock(kind)) => {
                in_code_block = true;
                code_block_buf.clear();
                code_block_lang = match kind {
                    CodeBlockKind::Fenced(lang) => sanitize_code_lang(&lang),
                    CodeBlockKind::Indented => String::new(),
                };
            }
            Event::End(TagEnd::CodeBlock) => {
                in_code_block = false;
                let fence_len = longest_backtick_run(&code_block_buf).max(2) + 1;
                let fence = "`".repeat(fence_len);
                out.push_str(&fence);
                out.push_str(&code_block_lang);
                out.push('\n');
                out.push_str(&code_block_buf);
                if !code_block_buf.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(&fence);
                out.push('\n');
                code_block_buf.clear();
                code_block_lang.clear();
            }
            _ => {}
        }
    }

    SanitizedMarkdown {
        markdown: out,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_spoofed_links_and_high_entropy_queries() {
        let md = "[https://bank.example/login](https://evil.example/phish?tok=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789)";
        let res = sanitize_markdown_ast(md);
        assert!(
            res.warnings
                .iter()
                .any(|w| matches!(w, MarkdownWarning::SpoofedLink { .. }))
        );
        assert!(
            res.warnings
                .iter()
                .any(|w| matches!(w, MarkdownWarning::HighEntropyQueryString(_)))
        );
    }

    #[test]
    fn preserves_formatting_and_code_blocks() {
        let md = "# Title\n\n**bold** *em* ~~del~~ `code`\n\n> quote\n\n- item\n\n```rust\nlet x = 1;\n```\n\n---";
        let res = sanitize_markdown_ast(md);
        assert!(res.markdown.contains("# Title"));
        assert!(res.markdown.contains("**bold**"));
        assert!(res.markdown.contains("*em*"));
        assert!(res.markdown.contains("~~del~~"));
        assert!(res.markdown.contains("`code`"));
        assert!(res.markdown.contains("```rust"));
        assert!(res.warnings.is_empty());
    }

    #[test]
    fn prevents_second_order_html_unescaping_and_is_idempotent() {
        let input = r"\<script>alert(1)\</script>";
        let once = sanitize_markdown_ast(input);
        assert!(!once.markdown.contains("<script"));
        let twice = sanitize_markdown_ast(&once.markdown);
        assert_eq!(once.markdown, twice.markdown);
        assert!(
            !twice
                .warnings
                .iter()
                .any(|w| matches!(w, MarkdownWarning::RawHtmlStripped))
        );
    }

    #[test]
    fn handles_control_obfuscation_encoded_and_split_mailto_and_punycode() {
        assert!(is_dangerous_uri("java\tscript:alert(1)"));
        assert!(is_dangerous_uri("java\u{200B}script:alert(1)"));
        assert!(is_dangerous_uri("\u{FF4A}avascript:alert(1)"));
        assert!(is_dangerous_uri("\x01javascript:alert(1)"));
        assert!(is_dangerous_uri("//evil.example/x"));
        assert!(!is_dangerous_uri("https://example.com/?a=1"));

        let long_body = "a".repeat(260);
        assert!(is_dangerous_uri(&format!(
            "mailto:a@b.test?%62ody={long_body}"
        )));
        let half = "b".repeat(150);
        assert!(is_dangerous_uri(&format!(
            "mailto:a@b.test?body={half}&body={half}"
        )));

        assert_eq!(
            extract_host_lower("https://[::1]:8080/path"),
            Some("[::1]".to_owned())
        );
        let puny = sanitize_markdown_ast("[ok](https://xn--bcher-kva.example/login)");
        assert!(
            puny.warnings
                .iter()
                .any(|w| matches!(w, MarkdownWarning::PunycodeHost(_)))
        );

        assert!(is_high_entropy_query(
            "https://example.com/?k=aB3cD9eF2gH7iJ4kL8mN1pQ5rS6tU"
        ));
        assert!(!is_high_entropy_query(
            "https://example.com/?a=aaaaaaaaaaaaaaaaaaaaaaaa"
        ));
    }

    #[test]
    fn prevents_dest_url_inline_code_and_code_block_second_order_breakouts() {
        // 1. Angle-bracketed dest_url containing `)` and remote image / raw HTML
        let link_attack = "[click](<https://example.com/a) ![evil](https://evil.example/x.png>)";
        let once = sanitize_markdown_ast(link_attack);
        let twice = sanitize_markdown_ast(&once.markdown);
        assert!(
            !twice
                .warnings
                .iter()
                .any(|w| matches!(w, MarkdownWarning::RemoteImageStripped(_))),
            "re-parsing sanitized link must not emit a remote image: {}",
            once.markdown
        );
        assert_eq!(once.markdown, twice.markdown);

        // 2. Inline code containing backticks + raw HTML
        let inline_attack = "``a` <script>alert(1)</script> `b``";
        let once_inline = sanitize_markdown_ast(inline_attack);
        let twice_inline = sanitize_markdown_ast(&once_inline.markdown);
        assert!(
            !twice_inline
                .warnings
                .iter()
                .any(|w| matches!(w, MarkdownWarning::RawHtmlStripped)),
            "re-parsing sanitized inline code must not emit raw HTML: {}",
            once_inline.markdown
        );
        assert_eq!(once_inline.markdown, twice_inline.markdown);

        // 3. Indented code block containing triple-backtick fence breakout + raw HTML
        let block_attack = "    ```\n    <script>alert(1)</script>\n";
        let once_block = sanitize_markdown_ast(block_attack);
        let twice_block = sanitize_markdown_ast(&once_block.markdown);
        assert!(
            !twice_block
                .warnings
                .iter()
                .any(|w| matches!(w, MarkdownWarning::RawHtmlStripped)),
            "re-parsing sanitized code block must not emit raw HTML: {}",
            once_block.markdown
        );
        assert_eq!(once_block.markdown, twice_block.markdown);

        // 4. Fenced code block info-string injection
        let lang_attack = "```rust <script>alert(1)</script>\nlet x = 1;\n```";
        let once_lang = sanitize_markdown_ast(lang_attack);
        assert!(!once_lang.markdown.contains("<script>"));
        let twice_lang = sanitize_markdown_ast(&once_lang.markdown);
        assert_eq!(once_lang.markdown, twice_lang.markdown);
    }

    #[test]
    fn blocks_mailto_body_that_expands_past_256_bytes_after_percent_encoding() {
        // CommonMark unescapes `\\` inside `<...>` to a single literal `\`.
        // 80 repetitions of `\x` produce a 160-byte raw body (< 256), which
        // `render_safe_dest_url` encodes as `%5Cx` -> 320 bytes (>= 256).
        let md_body = "\\\\x".repeat(80);
        let md = format!("[email me](<mailto:a@b.test?body={md_body}>)");
        let res = sanitize_markdown_ast(&md);
        assert!(
            res.warnings
                .iter()
                .any(|w| matches!(w, MarkdownWarning::DangerousUriBlocked(_))),
            "expected DangerousUriBlocked for percent-expanded mailto body: {:?}",
            res.warnings
        );
        assert!(!res.markdown.contains("mailto:"));
        assert_eq!(res.markdown.trim(), "email me");

        // Spaces expansion case: 90 literal spaces (90 bytes < 256) -> 270 bytes as `%20`.
        let spaced_body = " ".repeat(90);
        let md_spaced = format!("[spaces](<mailto:a@b.test?body={spaced_body}>)");
        let res_spaced = sanitize_markdown_ast(&md_spaced);
        assert!(
            res_spaced
                .warnings
                .iter()
                .any(|w| matches!(w, MarkdownWarning::DangerousUriBlocked(_)))
        );
        assert!(!res_spaced.markdown.contains("mailto:"));

        // Also assert the direct helper invariant on the raw vs safe URLs.
        let raw_url = format!("mailto:a@b.test?body={}", "\\x".repeat(80));
        assert!(!is_dangerous_uri(&raw_url));
        assert!(is_dangerous_uri(&render_safe_dest_url(&raw_url)));
    }
}
