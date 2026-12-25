# Module: `flutter/system_audit` (`client_flutter/lib/features/system_audit`)

- **Status:** `PRE-CODE` (UI scaffold)
- **Owner Skill:** `nuka-flutter-client`
- **Phase:** `F2`
- **Requirements:** `RF-26, RLEG-05`
- **ADRs:** `ADR-001`

## Responsibility
Audit and health viewer card showing monotonic HMAC chain verification status, `DR_RECOVERY_EPOCH`, and air-gap CRL status.

## Key Interfaces & Entry Points
- `client_flutter/lib/features/system_audit/system_audit_card.dart`: system audit card scaffold

## Dependencies & Forbidden Imports
- Allowed: `client_flutter/lib/core/`, `flutter_riverpod`
- Forbidden: `flutter_rust_bridge`, logging PII/tokens

## Invariants Enforced
- Read-only presentation; zero secret exposure

## Tests & Gates
- Widget tests: pending F2
