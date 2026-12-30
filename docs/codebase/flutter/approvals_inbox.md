# Module: `flutter/approvals_inbox` (`client_flutter/lib/features/approvals_inbox`)

- **Status:** `G4-PASS` (`ApprovalsInboxPage`, `ApprovalsController`, `FLAG_SECURE`, `137` symmetric ES/EN `.arb` keys)
- **Owner Skill:** `nuka-flutter-client`
- **Phase:** `F1B` Step 2A (L3 + `INQUIRY` + reconcile)
- **Requirements:** `RF-17, RF-23, RNF-09, RLEG-13, RHW-03`
- **ADRs:** `ADR-001`

## Responsibility
Verifiable HITL L3 approvals inbox displaying `canonical_args`, local SHA-256 verification fail-closed, Punycode/mismatch warnings, RFC 7396 typed edit fields, `INQUIRY` flow, `ES256` DER low-S signing trigger, and `UNKNOWN_EXTERNAL_OUTCOME` reconciliation UI.

## Key Interfaces & Entry Points
- `client_flutter/lib/features/approvals_inbox/approvals_inbox_page.dart`: `ApprovalsInboxPage`
- `client_flutter/lib/features/approvals_inbox/approvals_controller.dart`: `ApprovalsController`

## Dependencies & Forbidden Imports
- Allowed: `client_flutter/lib/core/`, `flutter_riverpod`
- Forbidden: `flutter_rust_bridge`, auto-approve shortcuts

## Invariants Enforced
- Never auto-retries L3 actions
- Local SHA-256 verification fail-closed against `l3_crypto.dart` recursive-descent 0-float + duplicate-key JSON parser (byte-for-byte Rust JCS parity)
- Hardware `ES256` confirmation required for L3 execution/reconcile
- Displays Punycode/mismatch warnings and RFC 7396 typed edit fields
- `FLAG_SECURE` enforced; `137` symmetric ES/EN `.arb` keys

## Tests & Gates
- Covered in `flutter test` (`113/113` PASS, `86.41%` overall / `88.51%` `lib/core/` line coverage, `0` analyzer issues)
