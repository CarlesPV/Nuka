# Module: `nuka-domain` (`core/nuka-domain`)

- **Status:** `G4-PASS` (`feat/f1b-step3-closure-evals-redteam`, uncommitted: Gates 0-3A/3B & Gate 4 CI Parity PASS, Gate 5 synced; live GPU/device runs pending hardware execution. `54` tests PASS incl. `iban_regex()` `find_at` cursor-loop fix closing `G3A-HIGH-01` fake-prefix & back-to-back IBAN bypasses + `f1b_step3_pii_golden_recall_tdd` 260 strict RFC 2606 ES/EN cases `Recall >= 0.98`, decoy FP `< 5%`, `100%` `'und'`/unverified `cloud_byo` rejection. Prior Step 2B baseline: `91.80%` line cov, 4/4 MVP libFuzzer targets)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F0` Step 3 (expanded F1A-F4.0; `F1B` Step 3 `pii.rs` + golden recall TDD)
- **Requirements:** `RF-01, RF-10, RF-17, RF-27, RLEG-01, RLEG-02, RLEG-03, RHW-03`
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
- `core/nuka-domain/src/pii.rs`: `PiiKind`, `PiiMatch`, `ScrubResult`, `is_valid_dni`, `is_valid_nie`, `is_valid_cif`, `is_valid_iban`, `find_valid_iban_end` + `find_at` cursor-loop fix (`G3A-HIGH-01` fake-prefix & back-to-back IBAN bypasses), `is_valid_spanish_ss`, `is_valid_luhn_card`, `scrub_pii`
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
- Barrier 3 (`markdown_ast.rs`) computes `safe_url = render_safe_dest_url(&url)` upfront on `Event::Start(Tag::Link)` and checks `is_dangerous_uri(&url) || is_dangerous_uri(&safe_url)` (preventing percent-encoding expansion pushing `mailto:body=` past `>= 256 B`), computes dynamic inline-code/fenced-block backtick runs, and sanitizes fenced language tags to preserve second-order idempotency
- JCS (RFC 8785) strictly rejects floating-point numbers, integers outside RFC 7493 `-(2^53 - 1)..=(2^53 - 1)`, and duplicate JSON object keys
- L3 actions enforce `30..=300s` lease bounds and never auto-retry on `UNKNOWN_EXTERNAL_OUTCOME`

## Tests & Gates
- Unit/proptest: `core/nuka-domain/src/lib.rs`, `core/nuka-domain/src/pii.rs`, `core/nuka-domain/tests/step3_domain_tdd.rs` (plus `step3_domain_tdd.proptest-regressions`), `core/nuka-domain/tests/f1b_step3_pii_golden_recall_tdd.rs`
- Fuzzing (isolated `fuzz/` workspace, `libfuzzer-sys 0.4.13`, dev-only outside commercial SBOM; 4/4 MVP targets PASS, `0` crashes): `fuzz_jcs_canonicalizer` (`289,783` runs), `fuzz_barrier1_unicode` (`20,739` runs), `fuzz_markdown_ast` (`29,581` runs), `fuzz_mcp_ics_parser` (`46,177` runs)
- Test count & measured coverage: `54` tests PASS (Gate 3A/3B Re-Audit PASS, Gate 4 CI Parity PASS; prior Step 2B baseline `49` tests, `91.80%` line coverage, target `>= 85%`)
