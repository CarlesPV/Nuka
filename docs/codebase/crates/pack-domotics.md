# Module: `pack-domotics` (`packs/pack-domotics`)

- **Status:** `PRE-CODE` (scaffold; B2C deferred)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F3` / `F4.x` (deferred)
- **Requirements:** `RF-03, RF-19, RF-20, RF-21, RF-22`
- **ADRs:** `ADR-001`

## Responsibility
Implements `SmartHomeBridge` (local Home Assistant `:8123` via `lan_ha`, strict L2 whitelist, Wyoming/ESPHome satellites, `microWakeWord`). Locks/alarms/covers/cameras excluded.

## Key Interfaces & Entry Points
- `packs/pack-domotics/src/lib.rs`: `PACK_ID` scaffold

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`http-client`)
- Forbidden: sibling `packs/*`, `ort`, `aws-lc-*`, Cast protocols

## Invariants Enforced
- Strictly **EXCLUDED** from `sku-b2b-f40`
- Zero mutual dependencies with sibling packs

## Tests & Gates
- Unit/integration: deferred to F3 / F4.x
- Coverage target: `>= 75%`
