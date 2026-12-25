# Module: `pack-corporate` (`packs/pack-corporate`)

- **Status:** `PRE-CODE` (scaffold; F4.0 B2B)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F4.0` (deferred)
- **Requirements:** `RF-03, RF-14, RNF-18`
- **ADRs:** `ADR-001`

## Responsibility
Implements B2B-only `MailProvider` (M365 Graph / Gmail REST / Nextcloud, 0 IMAP, BYO-OAuth), `Jira Cloud REST API v3`, optional OIDC SSO (never replaces `ES256`), and optional `Qdrant+LUKS` client.

## Key Interfaces & Entry Points
- `packs/pack-corporate/src/lib.rs`: `PACK_ID` scaffold

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`http-client`)
- Forbidden: sibling `packs/*`, IMAP libraries, `ort`, `aws-lc-*`

## Invariants Enforced
- Included ONLY in `sku-b2b-f40`
- Zero mutual dependencies with sibling packs

## Tests & Gates
- Unit/integration: deferred to F4.0
- Coverage target: `>= 75%`
