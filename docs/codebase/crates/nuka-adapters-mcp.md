# Module: `nuka-adapters-mcp` (`core/nuka-adapters-mcp`)

- **Status:** `G4-PASS` (`16` tests: `7` unit + `1` bin + `8` `f1b_step2b_mcp_class_a_tdd`, `78.26%` line cov)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F1B` Step 2B (Class A `stdio_sandboxed`; Class B `streamable_http_broker` F2/F4.0)
- **Requirements:** `RF-03, RF-15, RNF-10, RNF-11`
- **ADRs:** `ADR-010`

## Responsibility
Dual MCP broker (`ADR-010`): Class A `stdio_sandboxed` via `SandboxRunner` and Class B `streamable_http_broker` via `SafeHttpClient`, enforcing schema pinning and monotonic tainting of external tool output.

## Key Interfaces & Entry Points
- `core/nuka-adapters-mcp/src/lib.rs`: crate root (`#![deny(unsafe_code)]`), module exports
- `core/nuka-adapters-mcp/src/pinning.rs`: `TriplePinVerifier`, SHA-256 over open read-only FD + `libc::O_NOFOLLOW` + `(dev, ino)` `verify_path_unchanged()`, zero `unsafe` Rust
- `core/nuka-adapters-mcp/src/protocol.rs`: JCS canonical capabilities hash, Barrier 1 `sanitize_untrusted_text` + `<= 256` char error truncation, monotonic `TERCEROS` taint, Rust-authoritative `<server_id>.<tool>` namespacing + `tools_policy`
- `core/nuka-adapters-mcp/src/client.rs`: `StdioMcpSession` (`rmcp 3.17.0`), `capabilities_verified` latch, fail-closed `freeze_and_kill()` on malformed/mutated `notifications/tools/list_changed`, capped `pending_responses` buffer for empty-params refetch, `ClassAMcpClient` via `SandboxRunner` `McpClassA` profile
- `core/nuka-adapters-mcp/src/ics_parser.rs`: RFC 5545 folded lines, `RRULE`/`TZID`, `<= 2 MiB`, dangerous URI & mid-string `mailto:` stripping
- `core/nuka-adapters-mcp/src/bin/nuka-mcp-ics.rs`: `[[bin]] nuka-mcp-ics` (keeps exact 15 workspace crates)

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`crypto`, `http-client`), `rmcp 3.17.0` (`Apache-2.0`), `schemars 1.2.3` (`MIT`), `libc`
- Forbidden: `ort`, `aws-lc-*`, raw unprofiled HTTP clients

## Invariants Enforced
- All MCP output sets `is_tainted = 1` monotonically and traverses Barrier 1 (`<= 256` char error truncation)
- `TriplePinVerifier` enforces `O_NOFOLLOW` + `(dev, ino)` + SHA-256 over open read-only FD with zero `unsafe` Rust
- Fail-closed `freeze_and_kill()` on malformed/mutated `notifications/tools/list_changed`

## Tests & Gates
- Unit/bin/integration: `core/nuka-adapters-mcp/tests/f1b_step2b_mcp_class_a_tdd.rs` (`8` tests) + `7` unit + `1` bin (`16` total)
- Fuzzing: `fuzz/fuzz_targets/fuzz_mcp_ics_parser.rs` + 4 seeds in `evals/fuzz_corpus/fuzz_mcp_ics_parser/` (`46,177` runs, `0` crashes)
- Gate 3/4: `PASS` (`0` open findings, `78.26%` line cov, target `>= 75%`)
