# Module: `pack-personal` (`packs/pack-personal`)

- **Status:** `PRE-CODE` (scaffold)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F1B` (EIPD F2, corporate F4.0)
- **Requirements:** `RF-03, RF-15`
- **ADRs:** `ADR-001`

## Responsibility
Implements `CalendarProvider` (CalDAV priority, BYO-OAuth Google Calendar, sandboxed `.ics <= 2 MB` RFC 5545 parsing via `SandboxRunner` without auto-fetch).

## Key Interfaces & Entry Points
- `packs/pack-personal/src/lib.rs`: `PACK_ID` scaffold

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`http-client`)
- Forbidden: sibling `packs/*`, `ort`, `aws-lc-*`, unprofiled HTTP clients

## Invariants Enforced
- Zero mutual dependencies with sibling packs
- Included in `sku-personal`, `sku-b2b-f40`, `sku-b2c-f4x`

## Tests & Gates
- Unit/integration: pending F1B
- Coverage target: `>= 75%`
