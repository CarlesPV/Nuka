# Module: `nuka-domain` (`core/nuka-domain`)

- **Status:** `G4-PASS` (8 pure modules, `91.54%` line cov; `L3ActionStatus::Expired`, NFKC + Barrier 1 invisible-char hardening in `autonomy.rs`/`markdown_ast.rs`, hardened Barrier 1 `is_tag_whitespace` -> `ch.is_whitespace()` + fail-closed `<think>` >512B + `MAX_SANITIZE_PASSES`, Barrier 3 safe `dest_url` + dynamic backtick/fence escaping, JCS `±(2^53-1)` + unique-key rejection, TGSS `is_valid_spanish_ss`, fail-closed monotonic `RevocationCache`; 3 isolated F1A libFuzzer targets)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F0` Step 3 (expanded F1A-F4.0)
- **Requirements:** `RF-01, RF-10, RF-17, RF-27, RLEG-01, RLEG-02, RHW-03`
- **ADRs:** `ADR-001`

## Responsibility
Pure domain entities, authorization scopes, monotonic taint and classification lattices, L0-L3 autonomy and HITL state machine, Barrier 1 true-fixpoint sanitization, Markdown AST allowlist, JCS no-float helpers, deterministic ES/EN PII scrubbing, and in-memory revocation state. Zero I/O, zero network, zero wall clock, zero workspace dependencies.

## Key Interfaces & Entry Points
- `core/nuka-domain/src/lib.rs`: `TenantId`, `UserId`, `DeviceId`, `SessionId`, `ActionStorageScope`, `ActionId` (`act_vlt_*`/`act_eph_*`), `ScopedUserCtx`, `LanguageCode`, `RiskLevel`, `DataClassification`, `SpilloverState`, `TaintState`, `ConversationTaintModel`, `DomainError`, `validate_cloud_byo_allowed`
- `core/nuka-domain/src/autonomy.rs`: `DeploymentMode`, `UserRole`, `AuthMethod`, `AttestationTier`, `CrlStatus`, `can_manage_user`, `check_l3_device_eligibility`, `validate_ha_l2_service`, `validate_autonomous_search`, `validate_cloud_byo_policy`, `L3ActionStatus`, `L3Decision`, `ReconciledOutcome`, `L3ActionMachine` (`30..=300s` lease, default `120s`), `FieldType`, `EditableFieldSpec`, `EditableFieldsPolicy`, `ApprovedEditResult`, `merge_rfc7396`, `validate_approve_edited_patch`
- `core/nuka-domain/src/barrier1.rs`: `strip_thinking_blocks`, `sanitize_untrusted_text`, `wrap_untrusted_with_nonce`, `is_shiny_easter_egg`
- `core/nuka-domain/src/jcs.rs`: `validate_no_float`, `parse_json_no_float`, `canonicalize_jcs_no_float`, `sha256_jcs_no_float_hex`
- `core/nuka-domain/src/language.rs`: `LanguagePack`
- `core/nuka-domain/src/markdown_ast.rs`: `MarkdownWarning`, `SanitizedMarkdown`, `sanitize_markdown_ast`
- `core/nuka-domain/src/pii.rs`: `PiiKind`, `PiiMatch`, `ScrubResult`, `is_valid_dni`, `is_valid_nie`, `is_valid_cif`, `is_valid_iban`, `is_valid_spanish_ss`, `is_valid_luhn_card`, `scrub_pii`
- `core/nuka-domain/src/revocation.rs`: `RevocationCache` (incl. single-lock `RevocationCache::with_checked_read_guard` eliminating TOCTOU gap between revocation check and commit)

## Dependencies & Forbidden Imports
- Allowed: `serde`, `serde_json`, `serde_json_canonicalizer`, `sha2`, `hex`, `regex`, `pulldown-cmark`, `thiserror` (dev: `proptest`)
- Forbidden: any workspace crate, `tokio`, `reqwest`, `ort`, `aws-lc-*`, direct wall-clock calls, `unsafe`

## Invariants Enforced
- `#![forbid(unsafe_code)]`
- `TaintState::join` is strictly monotonic (`Tainted` absorbs `Clean`); `DataClassification` rejects downgrades; `ConversationTaintModel::fork_clean` inherits zero messages or summaries
- `LanguageCode::is_pii_ner_verified` fails closed to `es` and `en` only
- `validate_cloud_byo_allowed` and `validate_cloud_byo_policy` require `Clean` + verified language + `RiskLevel::L3`
- Barrier 1 strips `<think>...</think>` fail-closed (incl. `is_tag_whitespace` using `ch.is_whitespace()` to close `U+000B` vertical tab and Unicode whitespace bypasses, >512B attributes, nested `<`, unclosed EOF), strips control/bidi characters, escapes nonce delimiter collisions, and caps pathological nesting at `MAX_SANITIZE_PASSES = 256`
- Barrier 3 (`markdown_ast.rs`) escapes link `dest_url` delimiters, computes dynamic inline-code/fenced-block backtick runs, and sanitizes fenced language tags to preserve second-order idempotency
- JCS (RFC 8785) strictly rejects floating-point numbers, integers outside RFC 7493 `-(2^53 - 1)..=(2^53 - 1)`, and duplicate JSON object keys
- L3 actions enforce `30..=300s` lease bounds and never auto-retry on `UNKNOWN_EXTERNAL_OUTCOME`

## Tests & Gates
- Unit/proptest: `core/nuka-domain/src/lib.rs`, `core/nuka-domain/tests/step3_domain_tdd.rs` (plus `step3_domain_tdd.proptest-regressions`)
- Fuzzing (isolated `fuzz/` workspace, `libfuzzer-sys 0.4.13`, dev-only outside commercial SBOM; 30 seeds in `evals/fuzz_corpus/`): `fuzz/fuzz_targets/fuzz_jcs_canonicalizer.rs`, `fuzz/fuzz_targets/fuzz_barrier1_unicode.rs`, `fuzz/fuzz_targets/fuzz_markdown_ast.rs` (`265,559` post-hardening + `73,034` Gate 4 runs, `0` crashes)
- Test count & measured coverage: `91.54%` line coverage (target `>= 85%`)
