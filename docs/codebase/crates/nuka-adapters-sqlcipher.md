# Module: `nuka-adapters-sqlcipher` (`core/nuka-adapters-sqlcipher`)

- **Status:** `PRE-CODE` (linkage & `vec0` verified in Day-1 Spike)
- **Owner Skill:** `nuka-crypto-storage`
- **Phase:** `F0` (DDL in F1A/F1B)
- **Requirements:** `RF-09, RF-11, RF-13, RNF-05, RNF-07`
- **ADRs:** `ADR-002`

## Responsibility
Dual encrypted SQLCipher storage adapter (`nuka_vault.db` + `nuka_ephemeral.db`), `FTS5`, `sqlite-vec 0.1.9` `INT8[768]` vector store, copy-to-temp `rekey`, and 3 segregated async queues.

## Key Interfaces & Entry Points
- `core/nuka-adapters-sqlcipher/src/lib.rs`: `ADAPTER_NAME` scaffold
- `core/nuka-adapters-sqlcipher/Cargo.toml`: features `bundled-sqlcipher-vendored-openssl`, `fts5` (no-op marker; built into `rusqlite 0.44.0`), `sqlite-vec`, exclusive `ci-system-sqlite`

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`crypto`), `rusqlite 0.44.0`, `sqlite-vec 0.1.9`
- Forbidden: `reqwest`, `ort`, `aws-lc-*`

## Invariants Enforced
- `SQLCipher 4.21.0 community` / `SQLite 3.54.1` (tracking `sqlcipher-src 422.0.0` / `CVE-2026-119374`)
- `soft_heap_limit64 = 96 MiB`, `auto_vacuum = 2`, `temp_store = 2`, `secure-delete = 1`
- `vec0 int8[768]` 3rd `PARTITION KEY` (`tenant_id`, `owner_user_id`, `namespace`) verified

## Tests & Gates
- Day-1 Spike linkage PASS; `tests::sqlcipher_and_fts5_smoke` (`PRAGMA cipher_version` + `FTS5` in-memory) PASS; DDL/concurrency tests pending F1A
- Coverage target: `>= 75%`
