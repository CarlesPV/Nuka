# Module: `nuka-ports` (`core/nuka-ports`)

- **Status:** `IMPL` (24 exact port traits + `FakeClock`)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F0`
- **Requirements:** `RNF-16, RF-15, RF-16, RF-14, RF-19`
- **ADRs:** `ADR-001`

## Responsibility
Defines the exact 24 hexagonal port traits decoupling `nuka-domain`/`nuka-application` from all infrastructure, storage, AI, MCP, push, and sandbox adapters. Ships deterministic `FakeClock`.

## Key Interfaces & Entry Points
- `core/nuka-ports/src/lib.rs`: `LlmProvider`, `VisionProvider`, `SttProvider`, `TtsProvider`, `AudioDecoder`, `EmbeddingProvider`, `RerankProvider`, `OcrProvider`, `PiiScrubber`, `DiarizationProvider`, `VectorStore`, `VaultRepository`, `EphemeralRepository`, `AuditLogRepository`, `CryptoProvider`, `TombstoneLedger`, `MailProvider`, `CalendarProvider`, `SearchProvider`, `SmartHomeBridge`, `PushProvider`, `SandboxRunner`, `OtaUpdater`, `Clock`, `FakeClock`

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`
- Forbidden: adapters, packs, `reqwest`, `ort`, `aws-lc-*`, direct wall-clock calls, `unsafe`

## Invariants Enforced
- `#![forbid(unsafe_code)]`
- All time access routes through `trait Clock` (`FakeClock` in tests)
- `VaultRepository`, `EphemeralRepository`, `VectorStore` require `&ScopedUserCtx`

## Tests & Gates
- Unit: `core/nuka-ports/src/lib.rs` (`fake_clock_is_deterministic`)
- Coverage target: `>= 85%`
