# L3 Approvals, SafeHttpClient SSRF, Secret Hygiene, and CVE SLAs (Nuka v5.4.0)

Source of truth: `docs/03_Documento_de_Arquitectura.md` section 7, `docs/04_Ingenieria_Seguridad_y_QA.md` sections 2.1, 4.1, 6.2, `SECURITY.md`, and `RNF-08`/`RNF-09`/`RNF-13`.

## 1. `SafeHttpClient` Anti-SSRF (6 Isolated Profiles)

Implemented in `core/nuka-infra-common` (`feature = "http-client"`). Every outbound request from `packs/`, `nuka-adapters-ai`, `nuka-adapters-push`, and MCP Class B MUST use it.

### Profiles

| Profile | Allowed Consumer | Target Scope |
|---|---|---|
| `lan_ha` | `pack-domotics` only | Private LAN Home Assistant (`:8123`) / local Wyoming. Blocks `100.64.0.0/10`. |
| `loopback_searxng` | `pack-search` only | Strictly `127.0.0.1:8888` (external BYO SearXNG container). |
| `loopback_qdrant` | `pack-corporate` (F4.0) only | Strictly loopback `:6333` / `:6334` (optional Qdrant + LUKS). |
| `wg_internal_pinned` | `nuka-adapters-push` / GPU gateway client | WireGuard mesh (`100.64.0.0/10`) for self-hosted `ntfy` and `:8444` mTLS+SPKI gateway. |
| `corporate_intranet_allowlist` | `pack-corporate` (F4.0 opt-in) | Explicitly allow-listed private Nextcloud/Jira hosts. Blocks `100.64.0.0/10`. |
| `public_strict` | All other outbound calls | Public internet only. Blocks all private, reserved, transition, and `100.64.0.0/10` ranges. |

### Mandatory Enforcement Rules

1. **IP Pinning Pre-Connect:** Resolve DNS once, validate resolved IP against the active profile, pin that exact IP in `connect`, and preserve the original hostname for TLS SNI and SAN verification.
2. **Redirect IP Re-Validation:** Re-resolve and re-validate the target IP against the profile on **every** redirect hop. Reject any hop that violates the profile.
3. **Cross-Origin Credential Stripping:** Strip `Authorization` and any cookie headers on cross-origin `3xx` redirects.
4. **Protocol, Downgrade & IP Obfuscation:** TLS 1.3 with `ring` provider (`0 aws-lc-*`); strictly block **`https -> http` redirect downgrades**; reject non-canonical/obfuscated IP notations (decimal, octal, hex, short IPv4, IPv4-mapped IPv6); enforce zero plain HTTP except loopback profiles where explicitly scoped.

### Complete Blocked CIDR List (Outside Authorized Profile)

**IPv4:**
- `0.0.0.0/8` (Current network / "this host")
- `10.0.0.0/8` (RFC 1918 private)
- `100.64.0.0/10` (CGNAT / WireGuard; **exclusive to `wg_internal_pinned`**, blocked in `public_strict`, `lan_ha`, and `corporate_intranet_allowlist`)
- `127.0.0.0/8` (Loopback; allowed only in `loopback_*` profiles with pinned port)
- `169.254.0.0/16` (Link-local / cloud metadata)
- `172.16.0.0/12` (RFC 1918 private)
- `192.0.0.0/24` (IETF Protocol Assignments)
- `192.0.2.0/24` (TEST-NET-1)
- `192.168.0.0/16` (RFC 1918 private)
- `198.18.0.0/15` (Benchmarking)
- `198.51.100.0/24` (TEST-NET-2)
- `203.0.113.0/24` (TEST-NET-3)
- `224.0.0.0/4` (Multicast)
- `240.0.0.0/4` (Reserved)
- `255.255.255.255/32` (Limited broadcast)

**IPv6:**
- `::/128` (Unspecified)
- `::1/128` (Loopback)
- `::/96` (IPv4-compatible deprecated)
- `::ffff:0:0/96` (IPv4-mapped)
- `::ffff:0:0:0/96` (IPv4-translated)
- `64:ff9b::/96` (NAT64 well-known)
- `64:ff9b:1::/48` (NAT64 local-use)
- `100::/64` (Discard-only)
- `2001::/32` (Teredo)
- `2001:10::/28` (ORCHID)
- `2001:20::/28` (ORCHIDv2)
- `2001:db8::/32` (Documentation)
- `2002::/16` (6to4)
- `5f00::/16` (SRv6)
- `fc00::/7` (Unique Local Address)
- `fe80::/10` (Link-local)
- `ff00::/8` (Multicast)

## 2. L3 Approval, `APPROVE_EDITED` HTTP `422`, and Crash Reconciliation

1. **Canonical Signing:** All L3 decisions (`APPROVE`, `APPROVE_EDITED`, `REJECT`), `INQUIRY` replies, and reconciliations require hardware **`ES256` ASN.1 DER low-S** signatures over **RFC 8785 JCS** (zero `float`). Reject high-S, non-canonical DER, and OIDC-only approvals (`HTTP 403`).
2. **Domain Separation (`nuka-<domain>-v1\0`):**
   - `nuka-l3-approval-v1\0` (approval/edit/reject)
   - `nuka-l3-inquiry-v1\0` (user reply persisted in `inquiry_response_*`, `decision = NULL`, `status = 'PENDING_REVIEW'`, passed through Barrier 1)
   - `nuka-l3-reconcile-v1\0` (resolution of `UNKNOWN_EXTERNAL_OUTCOME`)
3. **`APPROVE_EDITED` HTTP `422` Audit (RFC 7396 Merge-Patch):**
   - **All routes:** Reject with **HTTP `422`** if patch violates `editable_fields_json` schema/types/length/regex, contains CRLF injection, introduces dangerous URIs, or alters immutable recipients.
   - **PII Re-Scrubbing (scoped):** Reject with **HTTP `422`** on detected PII (Rust Scrubber F1B + `GLiNER2` NER F2) strictly on `llm.escalate_cloud_byo`, `search.query`, and `pack-search.*`.
   - Never mutate payload after `ES256` signature verification.
   - Red-team verification covers split cases `9a` (PII re-scrubbing rejection in `cloud_byo`/`search`), `9b` (CRLF/URI injection), and `9c` (disallowed/immutable recipient).
4. **No Blind L3 Retry:** `EXECUTING_L3` uses a lease (`120 s` default, `T/3` heartbeat). On crash or lease expiry, state transitions strictly to **`UNKNOWN_EXTERNAL_OUTCOME`**. Only `POST /api/v1/l3/actions/{action_id}/reconcile` (`ES256`, `OWNER`/`ADMIN`) may resolve it to `EXECUTED` or **`RECONCILED_NOT_EXECUTED`** (recording 4 `reconciled_*` columns; never `FAILED` or auto-retry).
5. **Kill-Switch (Runbook 3):** `nuka-server admin kill-switch` executes in `< 100 ms`, freezes all **5 tables** (3 async queues + 2 L3 queues), terminates child MCP/workers/`llama-server`, cleans orphan UDS sockets, and logs to `security_audit_logs`.

## 3. Secret, Log, and Repository Hygiene

- **Runtime Memory/Disk:** `mlock` (`LimitMEMLOCK=64M`), `RLIMIT_CORE=0` on Linux LTS, encrypted swap (LUKS2 on Hub; `/dev/urandom` via `crypttab` on GPU Worker), zero plaintext temp files in `/tmp`, **`subtle::ConstantTimeEq`** constant-time compare for OTP/PASETO/HMAC/tokens, **`open_strict_0600`** (`O_NOFOLLOW`) `--api-key-file` (NTFS `icacls` on optional `8845HS` Vulkan dev), zero secrets in `argv` or `env`.
- **`llama-server` Router Isolation (`:8080`):** Enforce `erase_ok_mode=body_model` with `0500 --slot-save-path`; isolate `llama-server` inside a dedicated netns/loopback because its spawned child model instance listens on an ephemeral localhost port without inheriting `--api-key-file`.
- **MCP JSON-RPC Caps:** Cap `stdout <= 2 MiB`, enforce strict frame/message size limits and schema validation via `utoipa 6.0.0`/`schemars 1.2` (`additionalProperties: false`).
- **Log Redaction:** `tracing` uses **`RedactingJsonLayer`** + **`Redacted<T>`** stripping PASETO/Bearer tokens, PEM/hex keys (`>= 32` chars), BIP-39 mnemonics, DNI/NIE/CIF, IBAN, emails, and phones. Verify with `proptest`.
- **Public Repo Prohibitions (`SECURITY.md` + `gitleaks`):**
  - Zero private keys, BIP-39 seeds, PASETO/Bearer tokens, `vault_header.json`, `tombstones_ledger.enc`, or `*.db`.
  - Zero real private IPs, internal hostnames, or personal emails in F0-F3.
  - Zero unsafe serialized model/data files: `.pkl`, `.pt`, `.ckpt`, `.joblib`, `.h5`, `.hdf5`, `.keras`, `.dill`, `.cloudpickle`, `.mar`.
  - Zero `U+2014`, `U+2013`, `U+2713`, or emojis in `docs/`, `design/`, `assets/`, UI strings, and root legal files.

## 4. Vulnerability Disclosure & CVE Patch SLAs (`SECURITY.md`)

- **Pre-Commercial (F0-F3):** Best-effort handling; no contractual SLA. Report privately via GitHub Private Vulnerability Reporting (*Security -> Advisories*) or `@CarlesPV` (no personal email exposed).
- **Commercial B2B (F4.0+) Statutory CRA Reporting (Reg. EU 2024/2847 - invariant across all Tiers):**
  - Early warning to ENISA/CSIRT: **`< 24 h`**
  - Technical notification: **`< 72 h`**
  - Final report: **`< 14 d`**
- **Internal Tiered CVE Patch Policy (CRA/Security - NOT attributed to NIS2):**

| Severity | Tier F4.0 Launch (NBD Mon-Fri 09:00-18:00 CET) | Tier F4.0 Enterprise (MSP / 24/7 On-Call Required) |
|---|---|---|
| Critical, actively exploited (CRA, `CVSS >= 9.0`) | Mitigation/advisory `<= 72 h`; OTA patch `<= 7 d` | Mitigation `<= 48 h`; OTA patch `<= 72 h` (CRA actively exploited) |
| Critical, not exploited (`CVSS >= 9.0`) | `<= 10 d` | Mitigation `<= 48 h`; OTA patch `<= 7 d` |
| High (`CVSS 7.0-8.9`) | `<= 21 d` | `<= 14 d` |
| Medium (`CVSS 4.0-6.9`) | `<= 45 d` | `<= 30 d` |
| Low (`CVSS < 4.0`) | Next scheduled quarterly cycle | Next scheduled quarterly cycle |

*Note: A solo developer MUST NOT offer Tier F4.0 Enterprise until 24/7 MSP coverage is contracted.*
