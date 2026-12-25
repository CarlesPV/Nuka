# Module: `nuka-infra-common` (`core/nuka-infra-common`)

- **Status:** `IMPL` (F0 tags, `Redacted<T>`, `SafeHttpProfile`, `SystemClock`)
- **Owner Skill:** `nuka-crypto-storage`
- **Phase:** `F0` (`c2pa`, `ota`, `otel` in F4.0)
- **Requirements:** `RNF-07, RNF-08, RNF-09, RNF-13, RLEG-04, RLEG-05`
- **ADRs:** `ADR-002`

## Responsibility
Shared cross-cutting infrastructure behind 5 orthogonal Cargo features (`default = []`): `crypto`, `http-client`, `c2pa`, `ota`, `otel`. Never depends on adapters or packs.

## Key Interfaces & Entry Points
- `core/nuka-infra-common/src/lib.rs`: feature-gated module exports
- `core/nuka-infra-common/src/crypto.rs`: `tags::*` (`nuka-<domain>-v1\0`), `Redacted<T>`, `RedactingJsonLayer`
- `core/nuka-infra-common/src/http_client.rs`: `SafeHttpProfile` (6 isolated SSRF profiles)
- `core/nuka-infra-common/src/system_clock.rs`: `SystemClock` implementing `nuka_ports::Clock`

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `ring`, RustCrypto (`sha2`, `hkdf`, `aes-gcm`, `p256`, `ed25519-dalek`, `bip39`), `reqwest` (`rustls-no-provider`), `tokio-rustls` (`ring`), `jiff`, `tracing`
- Forbidden: `aws-lc-*`, `ort`, adapters, packs (`c2pa` feature forbids `reqwest`, `openssl`)

## Invariants Enforced
- Domain tags match `nuka-<domain>-v1\0`
- `Redacted<T>` masks `Debug`/`Display` as `[REDACTED]`
- Only `SystemClock` touches wall clock

## Tests & Gates
- Deny check: `--no-default-features --features crypto,http-client` (F0-F3)
- Coverage target: `>= 75%`
