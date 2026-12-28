# API v1, WSS, Dual MCP (`ADR-010`), and `SafeHttpClient` Contracts

## Port and Socket Map

| Port / Socket | Service | Bind | Auth / Protection |
| :--- | :--- | :--- | :--- |
| `TCP :8443` | `nuka-server` API v1 + WSS | WireGuard / LAN (0 public) | TLS 1.3 + SPKI pin, `PASETO v4.public` (`exp <= 15 min`), WSS 30 s first-frame ticket. |
| `TCP :8444` | `bins/nuka-gpu-gateway` (F3+) | WireGuard (`prod-worker-gpu`) | TLS 1.3 mTLS + SPKI pin + rotatable CSPRNG Bearer, `zero-vault-key-at-rest`, 4 endpoints: `/internal/v1/health` (`<= 1.0 s`), `/internal/v1/llm/*` (`<= 120 s`), `/internal/v1/docs/extract` (`<= 600 s`), `/internal/v1/stt/transcribe` (`<= 900 s`). |
| `TCP :8445` | `nuka-server` probes & metrics | `127.0.0.1` only | `GET /healthz`, `GET /readyz` (exempt from `503`), `GET /metrics` (OpenMetrics, 0 PII). |
| `TCP :8446` | Pre-boot unlock (B2B opt.) | WireGuard (`REMOTE_ES256`) | Ephemeral TLS 1.3; 32 B CSPRNG nonce (`TTL <= 60 s`, 1 use) + `OWNER` `ES256` (`nuka-boot-unlock-v1\0`); closes immediately after unlock. |
| `TCP :8080` | `llama-server` target GPU | `127.0.0.1` | `--api-key-file` (`open_strict_0600` Linux / `icacls` Win Vulkan), `--models-preset`, `--models-max 1`, `cache-ram = 0`, `erase_ok_mode=body_model` (`0500 --slot-save-path`). Isolate in dedicated netns because router child spawns on an ephemeral localhost port without inheriting `--api-key-file`. |
| `TCP :8081` | `nuka-server` `eval-harness` | `127.0.0.1` (OFF in release) | `X-Nuka-Test-Token` / `Bearer` + `Host == 127.0.0.1:8081` (`/test/agent-turn`, `/v1/chat/completions`). Must return `404` in release DAST. |
| `TCP :8082` | `llama-server` red-team judge | `127.0.0.1` (CI Puerta 5 / Workflow Gate 4 only) | `--api-key-file`, `evals/llama_presets_redteam.ini`, `-ngl 0`, cross-family. |
| `UDS` | Workers (`nuka-tts.sock`, `nuka-rag-ner.sock`, `nuka-doc-ingest.sock`) | Unix socket (`0600`) | CSPRNG IPC token via `stdin`/pipe/`0600` file (0 `env`), Linux sandbox no-net. |
| `TCP :2586` | `ntfy` self-hosted | WireGuard / Tailscale Free / LAN | Private CA TLS, bearer token per device, opaque `wake_id` (0 `ntfy.sh`, 0 `fcm_blind`). |
| `127.0.0.1:8888` / `:6379` | BYO `SearXNG` / `Valkey` | Docker `internal: true` | External BYO (excluded from commercial SBOM); `pack-search` uses `loopback_searxng`. |
| `TCP :8123` / `:10200` / `:10300` | HA / Wyoming satellites | Private LAN | `pack-domotics` (`lan_ha`), offline. |
| `TCP :6333` / `:6334` | Optional F4.0 `Qdrant + LUKS` | Loopback / private TLS | `pack-corporate` (`loopback_qdrant`), UUID + vector only. |

## OpenAPI 3.1 and HTTP Conventions

- **Single Source of Truth:** Generated from Rust via `utoipa 6.0.0`/`schemars 1.2` (`nuka-server admin export openapi` -> `contracts/openapi.v1.json`, `37` core endpoints / `49` full contract). Checked in Gate 3/pre-push with `scripts/check_openapi_diff.py` (`openapi-diff`) against Pydantic and Dart DTOs.
- **Errors:** RFC 9457 Problem Details (`application/problem+json`) with `X-Trace-Id` and zero PII (`400`/`401`/`403`/`404`/`409`/`412`/`422`/`423`/`429`/`503`).
- **Versioning & Pagination:** Integer `"v": 1` on all JSON payloads. Cursor pagination `?cursor=<opaque>&limit=<=100` (default `50`, max `100`).
- **Idempotency:** Mutating endpoints accept `Idempotency-Key` (UUID v4 / ULID, TTL `24 h`).
- **Payload Caps:** JSON `<= 1 MiB`; `STREAM` upload `<= 500 MiB`.
- **Hardened Headers (No Cookies, No CORS):** Cookies forbidden, CORS disabled. Mandatory: `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `Strict-Transport-Security`.
- **Rate Limits:** `/api/v1/devices/pair <= 10/min/IP` (max 3 attempts/token; `/confirm-sas` 1 attempt fail-closed); `/api/v1/auth/refresh <= 30/min/device`; rest of API `<= 120/min/session`.
- **TLS Body Privacy:** ARSOLP rights (`POST /api/v1/rgpd/subjects/{erase,restrict,access,rectify,export,object}`) pass identifiers only inside encrypted TLS JSON body (never in URL or logs).

## WSS Ticket Authentication

1. Client calls `POST /api/v1/ws/ticket` with valid `PASETO v4.public`.
2. Server issues a single-use opaque ticket bound to `(tenant_id, user_id, device_id, session_id)`, **TTL `30 s`**.
3. Client connects to `WSS /api/v1/ws` and sends the ticket **exclusively in the first JSON frame** (never query string or `Sec-WebSocket-Protocol`).
4. Server enforces **first-frame timeout `3 s`** and atomic single-use consumption.
5. Stream uses monotonic `seq` / `Last-Event-ID`, `ping`/`pong`, binary PTT frames `<= 64 KiB`, backpressure (`1009`/`1013`), and `< 250 ms` barge-in.

## Dual MCP Architecture (`ADR-010`, `rmcp >= 3.15.0` + `schemars 1.2`)

All tool names are namespaced `<pack_id>.<tool_name>`. Every MCP response, error, and description traverses Barrier 1 and sets `is_tainted = 1` monotonically.

- **Class A (`stdio_sandboxed`, `bin/mcp/`):**
  - Local parsers/logic with **zero kernel sockets** from F1B (`bwrap --unshare-all --unshare-net --die-with-parent --new-session --clearenv --cap-drop ALL` + AppArmor `/etc/apparmor.d/bwrap-userns-restrict` + `seccomp` + cgroup v2 `MemoryMax=256M`/`TasksMax=16` + `RLIMIT_FSIZE=0` + `stdout <= 2 MiB`).
  - Anti-TOCTOU (`fexecve`/`execveat`) triple SHA-256 pinning: `artifact_sha256`, `manifest_sha256`, and `server_capabilities_sha256` (RFC 8785 JCS) **re-verified on startup, every `tools/list`, and on `notifications/tools/list_changed` mid-session**.
- **Class B (`streamable_http_broker`, F2 / F4.0):**
  - Always mediated by Rust `SafeHttpClient` (never direct sockets from untrusted code).
  - OAuth 2.1 PKCE `S256` + RFC 9728/8414/8707 audience binding + isolated `l3_broker_credentials` (never exposed to MCP servers) + JCS capability pinning + `is_tainted = 1` + Barrier 1.

## `SafeHttpClient` (6 Isolated Anti-SSRF Profiles)

Resides in `core/nuka-infra-common` (`feature = "http-client"`). Pins resolved IP at `connect` while preserving original hostname for TLS SNI/SAN, re-validates IP on **every redirect hop**, strips `Authorization`/cookies on cross-origin redirects, and blocks all non-profile ranges:

| Profile | Exclusive Owner | Allowed Scope |
| :--- | :--- | :--- |
| `lan_ha` | `pack-domotics` | Local Home Assistant `:8123` LAN only |
| `loopback_searxng` | `pack-search` | `127.0.0.1:8888` BYO `SearXNG` only |
| `loopback_qdrant` | `pack-corporate` (F4.0) | `:6333`/`:6334` `Qdrant + LUKS` only |
| `wg_internal_pinned` | `nuka-adapters-push`, `nuka-adapters-ai` | `100.64.0.0/10` WireGuard pinned (`ntfy`, `:8444` mTLS+SPKI) only |
| `corporate_intranet_allowlist` | `pack-corporate` (F4.0 opt-in) | Explicit admin allowlist for Nextcloud/Jira private hosts |
| `public_strict` | Remaining outbound brokers | Public IPs only (blocks all private/reserved/transition CIDRs) |

For the complete canonical IPv4/IPv6 blocked CIDR list, see [l3-and-ssrf-audit.md](../../nuka-cybersecurity/references/l3-and-ssrf-audit.md) (single source of truth).
