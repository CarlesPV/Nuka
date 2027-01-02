# Module: `pack-personal` (`packs/pack-personal`)

- **Status:** `G4-PASS` (`11` tests: `5` unit + `6` `f1b_step2b_pack_personal_tdd`, `88.28%` line cov)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F1B` Step 2B (EIPD F2, corporate F4.0)
- **Requirements:** `RF-03, RF-15`
- **ADRs:** `ADR-001`

## Responsibility
Implements `CalendarProvider` (CalDAV priority, BYO-OAuth Google Calendar, sandboxed `.ics <= 2 MB` RFC 5545 parsing via `SandboxRunner` without auto-fetch).

## Key Interfaces & Entry Points
- `packs/pack-personal/src/lib.rs`: `PACK_ID`, `CalendarProvider` (`CalDAV` + BYO-OAuth Google Calendar HTTPS URL builders, `SafeHttpCalendarTransport`, sandboxed `.ics <= 2 MiB` via `SandboxRunner`, F1B scope guard, L0/L1/L3 risks)

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`http-client`)
- Forbidden: sibling `packs/*`, `ort`, `aws-lc-*`, unprofiled HTTP clients

## Invariants Enforced
- Zero mutual dependencies with sibling packs
- Included in `sku-personal`, `sku-b2b-f40`, `sku-b2c-f4x`
- `.ics <= 2 MiB` parsed strictly inside `SandboxRunner` with dangerous URI & mid-string `mailto:` stripping

## Tests & Gates
- Unit/integration: `packs/pack-personal/tests/f1b_step2b_pack_personal_tdd.rs` (`6` tests) + `5` unit (`11` total)
- Gate 3/4: `PASS` (`0` open findings, `88.28%` line cov, target `>= 75%`)
