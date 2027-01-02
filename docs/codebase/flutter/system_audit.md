# Module: `flutter/system_audit` (`client_flutter/lib/features/system_audit`)

- **Status:** `G4-PASS` (`DeviceManagementCard` & `DevicesController` complete; `system_audit_card.dart` adaptive 200% `TextScaler` layout, audit viewer F2)
- **Owner Skill:** `nuka-flutter-client`
- **Phase:** `F1A` Auth/Devices/Pairing (`system_audit_card.dart` pending `F2`)
- **Requirements:** `RF-23, RF-26, RF-27, RLEG-05, RLEG-13, RHW-03`
- **ADRs:** `ADR-001`

## Responsibility
Device pairing and lifecycle management UI (QR PoP / SAS + 8-digit OTP pairing, paginated inventory, dual-signed ES256 key rotation, immediate revocation) plus the read-only audit/health viewer scaffold (`system_audit_card.dart`, F2) showing monotonic HMAC chain verification status, `DR_RECOVERY_EPOCH`, and air-gap CRL status.

## Key Interfaces & Entry Points
- `client_flutter/lib/features/system_audit/device_management_card.dart`: `DeviceManagementCard` (paired device inventory, QR PoP/SAS pairing confirmation, key rotation, revocation actions, ES/EN localized, WCAG 2.2 AA/AAA)
- `client_flutter/lib/features/system_audit/devices_controller.dart`: `DevicesController`, `DevicesState`, `DevicesErrorCode` (Riverpod state controller wired to `NukaApiRepository` and `PairingCrypto`)
- `client_flutter/lib/features/system_audit/system_audit_card.dart`: adaptive 200% `TextScaler` layout scaffold (full audit viewer F2)

## Dependencies & Forbidden Imports
- Allowed: `client_flutter/lib/core/`, `flutter_riverpod`
- Forbidden: `flutter_rust_bridge`, logging PII/tokens

## Invariants Enforced
- Read-only audit presentation; zero secret/token exposure in logs or UI errors
- Fail-closed SAS/OTP confirmation and dual-signed ES256 key rotation via `PairingCrypto` / `JcsCanonicalizer`
- Zero new `pubspec.yaml` dependencies; zero forbidden Unicode/emojis in `.arb` strings

## Tests & Gates
- `client_flutter/test/f1a_auth_devices_pairing_test.dart` (part of `127/127` Flutter tests PASS, `85.93%` overall / `88.99%` `lib/core/` line coverage, `0` analyzer issues)
- Audit viewer widget tests (`system_audit_card.dart`): pending F2
