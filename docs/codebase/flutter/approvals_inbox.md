# Module: `flutter/approvals_inbox` (`client_flutter/lib/features/approvals_inbox`)

- **Status:** `PRE-CODE` (UI scaffold)
- **Owner Skill:** `nuka-flutter-client`
- **Phase:** `F1B` (L3), `F2` (`INQUIRY`)
- **Requirements:** `RF-17`
- **ADRs:** `ADR-001`

## Responsibility
Verifiable HITL L3 approvals inbox displaying `canonical_args`, Punycode/RFC 7396 diff, `ES256` DER low-S signing trigger, and `UNKNOWN_EXTERNAL_OUTCOME` reconciliation UI.

## Key Interfaces & Entry Points
- `client_flutter/lib/features/approvals_inbox/approvals_inbox_page.dart`: approvals inbox scaffold

## Dependencies & Forbidden Imports
- Allowed: `client_flutter/lib/core/`, `flutter_riverpod`
- Forbidden: `flutter_rust_bridge`, auto-approve shortcuts

## Invariants Enforced
- Never auto-retries L3 actions
- Hardware `ES256` confirmation required for L3 execution/reconcile

## Tests & Gates
- Widget tests: pending F1B
