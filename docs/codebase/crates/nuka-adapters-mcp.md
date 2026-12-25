# Module: `nuka-adapters-mcp` (`core/nuka-adapters-mcp`)

- **Status:** `PRE-CODE` (scaffold)
- **Owner Skill:** `nuka-rust-core`
- **Phase:** `F1B`
- **Requirements:** `RF-03, RNF-10, RNF-11`
- **ADRs:** `ADR-010`

## Responsibility
Dual MCP broker (`ADR-010`): Class A `stdio_sandboxed` via `SandboxRunner` and Class B `streamable_http_broker` via `SafeHttpClient`, enforcing schema pinning and monotonic tainting of external tool output.

## Key Interfaces & Entry Points
- `core/nuka-adapters-mcp/src/lib.rs`: scaffold placeholder

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`crypto`, `http-client`)
- Forbidden: `ort`, `aws-lc-*`, raw unprofiled HTTP clients

## Invariants Enforced
- All MCP output sets `is_tainted = 1` monotonically and traverses Barrier 1

## Tests & Gates
- Unit/security: pending F1B
- Coverage target: `>= 75%`
