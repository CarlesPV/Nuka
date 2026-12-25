---
name: nuka-code-docs
description: Maintains Nuka v5.4.0 AI-first living Markdown documentation under docs/codebase/, including INDEX.md, per-crate/worker/Flutter-feature module cards, INVARIANTS.md, SPIKE_LOG.md, CHANGE_LOG.md, and the 62-requirement traceability matrix. Activate during Gate 5 after any architectural, API, DDL, crate, worker, or Flutter feature change, or to detect drift against docs/01..04.
---

# Nuka AI-First Codebase Documentation Skill (`nuka-code-docs`)

## 1. Purpose and Activation

Use this skill to execute **Gate 5 (AI-First Codebase Docs Sync)** by keeping compact, deterministic, token-efficient Markdown documentation under `docs/codebase/` synchronized with the actual source tree and frozen `v5.4.0` specifications (`docs/01..04`).

Activate when:
- Closing Gate 5 after implementing or modifying any Rust crate, Python worker, Flutter feature, API/WSS endpoint, DDL migration, ADR, or invariant.
- Recording Day-1 Spike outcomes (`SPIKE_LOG.md`) or checking requirement traceability (`RF`/`RNF`/`RLEG`/`RHW`).
- Detecting documentation drift between `docs/01..04`, `docs/codebase/`, and live code.

## 2. Scope and Boundaries

| In Scope | Out of Scope (Delegate To) |
|---|---|
| `docs/codebase/` AI-first Markdown registry (`INDEX.md`, module cards, logs) | Formal Word (`.docx`) deliverables in `docs_oficiales/` (`docx-generator`) |
| 62-requirement traceability matrix & drift checks against `docs/01..04` | Approving architecture or ADRs (`nuka-architect-orchestrator`) |
| Token-efficient module summaries for LLM agents | Security/compliance sign-off (`nuka-cybersecurity`, `nuka-compliance-licensing`) |
| Checking forbidden Unicode (`U+2014`, `U+2013`, `U+2713`, emojis) in `docs/codebase/` | Writing production code or test suites (specialist skills) |

## 3. Mandatory Gate 5 Workflow

1. **Locate Affected Units:** Identify every modified crate (`core/`, `packs/`, `bins/`), Python worker (`workers/`), or Flutter feature (`client_flutter/lib/features/`).
2. **Update Module Cards:** Create or update the corresponding card under `docs/codebase/` following [ai-doc-schema.md](./references/ai-doc-schema.md). Keep each card concise, factual, and free of duplicated prose.
3. **Update Invariants, Spike Log & Traceability:**
   - Update `docs/codebase/INVARIANTS.md` if any invariant changed or gained enforcement.
   - Update `docs/codebase/SPIKE_LOG.md` when recording Day-1 Spike measurements (`Qwen3.5-4B` SSM bleed, Jinja hash, `docling-slim` `0 torch`, SQLCipher).
   - Update the traceability rows (`RF`/`RNF`/`RLEG`/`RHW` -> source -> tests -> gate status) using [traceability-template.md](./references/traceability-template.md).
4. **Append `CHANGE_LOG.md` Entry:** Record date, requirement IDs, files touched, Gate 0-4 verification status, and breaking changes (if any).
5. **Run Sync Check:**
   ```bash
   python .agents/skills/nuka-code-docs/scripts/check_code_docs_sync.py
   ```
   Confirm exit `0` with zero missing module cards and zero forbidden Unicode/emojis.
6. **Sync Tier-2 Operational Memory (when present):** After `check_code_docs_sync.py` passes, if `.agents/scripts/project_memory.py` exists, run `python .agents/scripts/project_memory.py set-phase ...` and/or `handoff ...` so live operational memory under `.agents/state/` stays aligned with Gate 5.

## 4. Non-Negotiable Hygiene & Precision Rules

- **Markdown only under `docs/codebase/`:** Never generate `.docx` files under this skill; route formal Word reports exclusively to `docx-generator`.
- **Zero forbidden characters:** Zero `U+2014`, zero `U+2013`, zero `U+2713`, zero emojis; use ASCII `-`.
- **Zero secrets or PII:** Never paste tokens, real IPs, personal emails, BIP-39 seeds, or sample private payloads into module cards.
- **No speculative docs:** Mark unimplemented modules as `PLANNED` (or `PRE-CODE`); record exact file paths and symbols only when they exist in the repository.

## 5. References and Scripts

- [AI-First Codebase Documentation Schema](./references/ai-doc-schema.md)
- [62-Requirement Traceability Matrix Template & Drift Checklist](./references/traceability-template.md)
- [Codebase Docs Sync Checker Script](./scripts/check_code_docs_sync.py)

## 6. Verification Checklist

- [ ] Every crate/worker/Flutter feature present in the repo has a matching card under `docs/codebase/`.
- [ ] Modified invariants, Spike metrics, and `CHANGE_LOG.md` entries are updated accurately.
- [ ] Traceability links map exact `RF`/`RNF`/`RLEG`/`RHW` IDs to real source and test paths.
- [ ] No formal `.docx` work done here; no secrets/PII; zero forbidden Unicode/emojis.
- [ ] `check_code_docs_sync.py` exits `0`.
