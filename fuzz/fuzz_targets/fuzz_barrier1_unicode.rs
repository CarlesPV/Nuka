#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use nuka_domain::barrier1::{
    is_shiny_easter_egg, sanitize_untrusted_text, strip_thinking_blocks, wrap_untrusted_with_nonce,
};
use regex::Regex;

const TEST_NONCE: &str = "0123456789abcdef0123456789abcdef";

fn forbidden_control_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)<\|[^|>\n]*\|>|<\|turn>|<turn\|>|<start_of_turn>|<end_of_turn>|<unused[0-9]+>|</?untrusted_data_[0-9a-zA-Z_]*>?|<think(?:\s[^>]*|\s*/?\s*)?>|</think\s*>|</?tool_call(?:\s[^>]*)?>",
        )
        .expect("static regex valid")
    })
}

fn forbidden_directive_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?im)(^|[ \t;|>.,:!?])/(?:no_)?think\b").expect("static directive regex valid")
    })
}

fn contains_forbidden_invisible(s: &str) -> bool {
    s.chars().any(|ch| {
        matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{206A}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
                | '\u{E0100}'..='\u{E01EF}'
        )
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    // Exercise standalone `strip_thinking_blocks` on arbitrary untrusted text without panicking.
    let stripped = strip_thinking_blocks(text);
    assert!(
        stripped.len() <= text.len(),
        "strip_thinking_blocks must never expand input length"
    );

    let clean = sanitize_untrusted_text(text);
    let clean2 = sanitize_untrusted_text(&clean);
    assert_eq!(
        clean, clean2,
        "Barrier 1 sanitize_untrusted_text must reach a strict fixpoint"
    );
    assert_eq!(
        strip_thinking_blocks(&clean),
        clean,
        "strip_thinking_blocks must be a no-op on Barrier 1 sanitized output"
    );
    assert!(
        !contains_forbidden_invisible(&clean),
        "Barrier 1 output must contain zero forbidden invisible/bidi/tag/VS characters"
    );
    assert!(
        !forbidden_control_re().is_match(&clean),
        "Barrier 1 output leaked forbidden control/think/tool_call/delimiter token: {clean:?}"
    );
    assert!(
        !forbidden_directive_re().is_match(&clean),
        "Barrier 1 output leaked forbidden /think or /no_think directive: {clean:?}"
    );

    let wrapped = wrap_untrusted_with_nonce(text, TEST_NONCE)
        .expect("wrap_untrusted_with_nonce must succeed with valid 128-bit hex nonce");
    let open_tag = format!("<untrusted_data_{TEST_NONCE}>");
    let close_tag = format!("</untrusted_data_{TEST_NONCE}>");
    assert_eq!(wrapped.matches(&open_tag).count(), 1);
    assert_eq!(wrapped.matches(&close_tag).count(), 1);

    assert!(
        !is_shiny_easter_egg(text, true),
        "Shiny easter egg must always fail closed when tainted"
    );
    let _ = is_shiny_easter_egg(text, false);
});
