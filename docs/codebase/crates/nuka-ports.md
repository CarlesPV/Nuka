# Module: `nuka-ports` (`core/nuka-ports`)

- **Status:** `G4-PASS` (24 exact port traits + 24 deterministic fakes, 4 tests, `89.01%` line coverage)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F0` Step 3
- **Requirements:** `RNF-16, RF-15, RF-16, RF-14, RF-19`
- **ADRs:** `ADR-001`

## Responsibility
Defines the exact 24 hexagonal port traits decoupling `nuka-domain`/`nuka-application` from all infrastructure, storage, AI, MCP, push, and sandbox adapters. Ships deterministic in-memory fakes for all 24 ports (including `FakeClock`).

## Key Interfaces & Entry Points
- `core/nuka-ports/src/lib.rs`: `LlmProvider`, `VisionProvider`, `SttProvider`, `TtsProvider`, `AudioDecoder`, `EmbeddingProvider`, `RerankProvider`, `OcrProvider`, `PiiScrubber`, `DiarizationProvider`, `VectorStore`, `VaultRepository`, `EphemeralRepository`, `AuditLogRepository`, `CryptoProvider`, `TombstoneLedger`, `MailProvider`, `CalendarProvider`, `SearchProvider`, `SmartHomeBridge`, `PushProvider`, `SandboxRunner`, `OtaUpdater`, `Clock`, `FakeClock`
- `core/nuka-ports/src/fakes.rs`: deterministic in-memory fake implementations for all 24 port traits

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`
- Forbidden: adapters, packs, `reqwest`, `ort`, `aws-lc-*`, direct wall-clock calls, `unsafe`

## Invariants Enforced
- `#![forbid(unsafe_code)]`
- All time access routes through `trait Clock` (`FakeClock` in tests)
- `VaultRepository`, `EphemeralRepository`, `VectorStore`, `AuditLogRepository`, `MailProvider`, and `CalendarProvider` require `&ScopedUserCtx`

## Tests & Gates
- Unit/integration: `core/nuka-ports/src/lib.rs` (`fake_clock_is_deterministic`), `core/nuka-ports/tests/step3_ports_fakes_tdd.rs`
- Test count & measured coverage: `4` tests passing, `89.01%` line coverage (target `>= 75%`)
