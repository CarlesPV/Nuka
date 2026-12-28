---
name: nuka-rust-core
description: >-
  Implements Nuka v5.4.0 hexagonal Rust backend crates (core/, packs/,
  nuka-server, nuka-gpu-gateway), API v1 / WSS contracts, Dual MCP (ADR-010),
  SafeHttpClient, GPU/RAM arbitration, and the L0-L3 HITL state machine.
  Use when authoring or reviewing Rust code, Axum routes, WebSocket tickets,
  MCP brokers, async queues, or nuka-server admin subcommands.
---

# Nuka Rust Core (`nuka-rust-core`)

Owns implementation of the 15-crate hexagonal Rust backend (100% Linux LTS: `Ubuntu Server 26.04 LTS` / WSL2) under `edition = "2024"`, `rustc 1.100.1`, MSRV `1.92`.

## Scope and Boundaries

- **Owns:** `nuka-domain`, `nuka-ports`, `nuka-application`, `nuka-adapters-ai`, `nuka-adapters-mcp`, `nuka-adapters-push`, `nuka-server` (incl. `nuka-server admin`), `packs/*`, `bins/nuka-gpu-gateway`, `SafeHttpClient` (`nuka-infra-common` `http-client`), API v1/WSS, and the L0-L3 state machine.
- **Does NOT own:** Cryptographic primitives, HKDF/AAD/NUKT formats, or SQLCipher DDL/rekey (`nuka-crypto-storage`); Python workers/ONNX/TTS internals (`nuka-ai-python-voice`); Flutter/Dart UI (`nuka-flutter-client`); CI/AppArmor/cgroup/restic ops (`nuka-devsecops-infra`); independent security audits (`nuka-cybersecurity`).

## Mandatory Implementation Workflow

1. **Confirm Gate 0 and Gate 1:** Start only with mapped requirement IDs and failing deterministic TDD tests using `nuka_ports::Clock` (zero network).
2. **Apply Rust & Determinism Conventions:** Read [rust-conventions.md](./references/rust-conventions.md) for `#![forbid(unsafe_code)]`, `tokio-rustls` + `ring`, `trait Clock`, `RedactingJsonLayer`/`Redacted<T>`, `<= 192 MiB RSS` idle budget, GPU semaphore / RAM arbiter, and `nuka-server admin` commands.
3. **Implement Exact Contracts:** Follow [api-wss-mcp-contracts.md](./references/api-wss-mcp-contracts.md) for ports (`:8443`, `:8444`, `:8445`, `:8446`, `:8080`, `:8081`), OpenAPI 3.1 + RFC 9457, WSS 30 s/3 s ticket auth, Dual MCP (`ADR-010`), and `SafeHttpClient` 6 profiles.
4. **Enforce L0-L3 Invariants:** Follow [l3-state-machine.md](./references/l3-state-machine.md) for `PENDING_REVIEW`, `WAITING_DATA`/`INQUIRY`, `EXECUTING_L3` (120 s lease), `UNKNOWN_EXTERNAL_OUTCOME`, `RECONCILED_NOT_EXECUTED`, RFC 7396 `APPROVE_EDITED` HTTP 422, and `RwLock` cross-DB revocation.
5. **Run Invariant Scanner:** Execute [check_rust_invariants.py](./scripts/check_rust_invariants.py) to catch direct wall-clock calls outside `SystemClock`, `unsafe`, `aws-lc-*`, and misplaced `ort`.
6. **Hand Off to Gates 3-5:** Never audit or approve your own code. Route changes to `nuka-cybersecurity`, `nuka-compliance-licensing`, `nuka-qa-testing`, and `nuka-code-docs`.

## Reference Guides and Scripts

- [rust-conventions.md](./references/rust-conventions.md): Toolchain, `#![forbid(unsafe_code)]`, `global-min-publish-age`, `ring`, `Clock`, redaction, RSS budget, `nuka-server admin`, GPU semaphore & RAM arbiter.
- [api-wss-mcp-contracts.md](./references/api-wss-mcp-contracts.md): All server/local ports, OpenAPI 3.1 & RFC 9457 rules, rate limits, WSS tickets, Dual MCP `ADR-010`, and `SafeHttpClient` 6 profiles + SSRF CIDRs.
- [l3-state-machine.md](./references/l3-state-machine.md): L0-L3 matrix, taint rules, `INQUIRY`, `EXECUTING_L3` lease, `UNKNOWN_EXTERNAL_OUTCOME`, `RECONCILED_NOT_EXECUTED`, RFC 7396 HTTP 422 rules, and `RwLock` revocation.
- [check_rust_invariants.py](./scripts/check_rust_invariants.py): Python 3 static invariant scanner across `core/`, `packs/`, `bins/` (handles pre-code state cleanly).

## Verification Checklist

- [ ] `edition = "2024"`, MSRV `1.92`, `rustc 1.100.1`, `[registry] global-min-publish-age = "7 days"`.
- [ ] `#![forbid(unsafe_code)]` on `nuka-domain`, `nuka-ports`, `nuka-application` (pure core).
- [ ] Zero `Utc::now()`, `Local::now()`, `SystemTime::now()`, or `Instant::now()` outside `SystemClock`.
- [ ] Zero `aws-lc-*`, `pasetors`, `orion`, or `chrono`; `rustls 0.23.49` + `ring`, `tokio 1.54.2`, `jiff 1.1.1`, `utoipa 6.0.0`; `0 ort` in `nuka-server`, `nuka-adapters-ai`, `nuka-gpu-gateway`.
- [ ] `#![deny(unsafe_code)]` on adapters/server/bins (`#[allow(unsafe_code)]` only in `ffi.rs`), `open_strict_0600` for secret files, no `std::sync` lock across `.await`, `.no_proxy()` on loopback clients.
- [ ] `<think>...</think>` stripped before persistence or UI; secrets/PII wrapped in `Redacted<T>`.
- [ ] `cargo clippy -p` and `cargo check -p` executed separately per crate and SKU (`sku-personal`, `sku-b2b-f40`).
- [ ] No auto-retry of L3 actions; `UNKNOWN_EXTERNAL_OUTCOME` requires signed `ES256` reconciliation.
