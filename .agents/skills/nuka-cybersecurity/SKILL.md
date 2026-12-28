---
name: nuka-cybersecurity
description: Audits Nuka v5.4.0 security posture across OWASP 4x10 (LLM, ASI, MCP, API), STRIDE, the 6 anti-IPI barriers, MCP dual-class pinning, SafeHttpClient SSRF profiles, L3 approval invariants, CVE SLAs, and repository hygiene. Activate for Gate 3 independent security audits, threat modeling, DAST reviews, SSRF/L3/MCP changes, and secret or hygiene scans.
---

# Nuka Cybersecurity Audit Skill (`nuka-cybersecurity`)

## 1. Purpose and Activation

Use this skill to perform independent **Gate 3** security audits and threat reviews for Nuka (`v5.4.0`, `Day-1 Spike 5/5 PASS`, `F0 DONE`, `F1A Step 1 DONE`). An agent that wrote the implementation MUST NOT self-audit under this skill.

Activate when:
- Reviewing changes touching authentication (`PASETO v4.public`, `ES256`, QR PoP/SAS, `RwLock` revocation), authorization (`RBAC`, `ScopedUserCtx`, `ARSOLP`), L3 approvals, or `nuka-infra-common` (`crypto`, `http-client`).
- Reviewing `prompts/*.txt`, `models.lock.json`, `contracts/openapi.v1.json`, or `evals/generators/` (synthetic seeding isolation).
- Reviewing MCP servers/brokers (`ADR-010`), Barrier 1-6 prompt-injection controls, Markdown AST sanitizers, VLM/OCR pipelines, or `llama-server` KV isolation (`body_model`, `0500 --slot-save-path`, router child netns isolation).
- Running pre-release DAST checklists, CVE triage aligned to `SECURITY.md`, or repository hygiene audits.

## 2. Scope and Boundaries

| In Scope | Out of Scope (Delegate To) |
|---|---|
| Gate 3 security review (`OWASP 4x10`, STRIDE, ISO 27001/42001 mapping) | Cryptographic primitive design & SQLCipher DDL (`nuka-crypto-storage`) |
| 6 anti-IPI barriers, MCP triple pinning, `tools/list_changed` rug-pull | Air-gap Promptfoo/Garak/PyRIT/DeepEval runs (`nuka-ai-redteam-evals`) |
| `SafeHttpClient` 6 profiles, CIDR blocks, HTTP headers, DAST checks | TDD test authoring, coverage, fuzzing, mutants (`nuka-qa-testing`) |
| Secret/PII hygiene, CVE SLA triage, `SECURITY.md` escalation rules | License allowlists, RGPD/AI Act/CRA legal text (`nuka-compliance-licensing`) |
| Finding severity classification (Critical/High/Medium/Low) | Living codebase documentation updates (`nuka-code-docs`) |

## 3. Mandatory Gate 3 Audit Workflow

1. **Identify Attack Surface:** Map changed files and endpoints against [owasp-4x10-checklist.md](./references/owasp-4x10-checklist.md) (`LLM01-LLM10`, `ASI01-ASI10`, `MCP01-MCP10`, `API1-API10`, STRIDE) and note affected `RNF-08`..`RNF-11` / `RNF-13` / `RNF-18` IDs.
2. **Verify Anti-IPI and MCP Controls:** For any external, third-party, RAG, `.ics`, `inquiry_response`, VLM, or MCP data flow, check all 6 barriers and JCS capability pinning in [6-barriers-ipi-and-mcp.md](./references/6-barriers-ipi-and-mcp.md).
3. **Verify Network, L3, and Secret Controls:** Audit outbound HTTP calls, redirect handling, `APPROVE_EDITED` HTTP `422` rules, `EXECUTING_L3` reconciliation, `RedactingJsonLayer` + `Redacted<T>`, and CVE SLA impact using [l3-and-ssrf-audit.md](./references/l3-and-ssrf-audit.md).
4. **Run Repo Hygiene Scan:** Execute the deterministic audit script:
   ```bash
   python .agents/skills/nuka-cybersecurity/scripts/audit_repo_hygiene.py
   ```
5. **Confirm DAST & Negative Checks:** Verify `release` builds return HTTP `404` on `/test/agent-turn` and `/v1/chat/completions`, enforce no cookies / no CORS / security headers, enforce `:8444` mTLS in F3+, and check `0` `<think>` leaks.
6. **Issue Gate 3 Verdict:** Output `PASS` (zero Critical/High open findings) or `BLOCK` (list exact finding ID, OWASP/STRIDE mapping, file/line, exploit scenario, and required remediation). Hand off to `nuka-qa-testing` / `nuka-ai-redteam-evals` for Gate 4.

## 4. Non-Negotiable Red Lines

- `is_tainted = 1` is strictly monotonic; `TERCEROS` and `CONFIDENTIAL` never reach `tier:cloud_byo`, autonomous `search.query`, Layer 2 memory, or `async_jobs_and_outbox`.
- Never auto-retry L3 actions after lease expiry or crash; `UNKNOWN_EXTERNAL_OUTCOME` requires hardware `ES256` reconciliation (`EXECUTED` or `RECONCILED_NOT_EXECUTED`).
- OIDC SSO tokens never substitute for local hardware `ES256` DER low-S signatures on L3 actions (`HTTP 403`).
- `nuka-server` keeps `0 bytes ort`, `0 aws-lc-*`, `eval-harness` compiled off in `release`, and `RedactingJsonLayer` + `Redacted<T>` enabled.
- Zero private keys, BIP-39 seeds, PASETO/Bearer tokens, `vault_header.json`, `tombstones_ledger.enc`, `*.db`, real private IPs, personal emails, or unsafe serialized model files in the repository.

## 5. References and Scripts

- [OWASP 4x10, STRIDE, and DAST Checklist](./references/owasp-4x10-checklist.md)
- [6 Anti-IPI Barriers and MCP Dual-Class Specification](./references/6-barriers-ipi-and-mcp.md)
- [L3, SafeHttpClient SSRF, Secrets, and CVE SLA Audit Guide](./references/l3-and-ssrf-audit.md)
- [Repository Hygiene Audit Script](./scripts/audit_repo_hygiene.py)

## 6. Verification Checklist

- [ ] Applicable `LLM`, `ASI`, `MCP`, `API`, and `STRIDE` rows evaluated with concrete code/test evidence.
- [ ] All untrusted inputs verified to set `is_tainted = 1` and traverse Barrier 1 (idempotent loop + nonce `>= 64 b`).
- [ ] Outbound requests routed exclusively through `SafeHttpClient` with exact profile and redirect IP re-validation.
- [ ] L3 mutations reject unvalidated/PII/CRLF/recipient-tampered `APPROVE_EDITED` payloads with HTTP `422`.
- [ ] `audit_repo_hygiene.py` exits `0` with zero forbidden characters, secrets, emails, or unsafe artifacts.
- [ ] Release DAST assertions confirmed (`404` debug routes, no cookies, no CORS, security headers, mTLS `:8444` F3+).
- [ ] Findings documented cleanly without exposing real secrets or PII; zero self-approval of own code.
