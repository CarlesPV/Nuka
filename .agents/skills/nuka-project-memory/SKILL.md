---
name: nuka-project-memory
description: Manages Nuka's live operational memory and multi-agent coordination state under gitignored .agents/state/ (SessionStart briefings, task/scope claims with TTL leases, active blockers, overlap alerts, and session handoffs). Activate when starting/handing off non-trivial tasks, coordinating parallel chats in the same workspace, logging active blockers/audit findings, or inspecting live project progress across Gates 0-4.
---

# Nuka Operational Memory Skill (`nuka-project-memory`)

## 1. Purpose & Two-Tier Model

Nuka separates persistent specification docs from live execution state:

| Tier | Location | Lifecycle & Ownership | Git Status |
|---|---|---|---|
| Tier 1 | `docs/codebase/` | Living Markdown registry synced at **Gate 5** (`nuka-code-docs`) | Committed |
| Tier 2 | `.agents/state/` | Live operational memory across **Gates 0-4** and parallel chats (`nuka-project-memory`) | Gitignored |

Activate this skill when starting or handing off non-trivial work, coordinating parallel Antigravity chats in the same workspace, logging active blockers or audit findings, or inspecting live project progress.

## 2. Automatic Hook Lifecycle

Workspace hooks maintain `.agents/state/` automatically with zero manual boilerplate:

- **`SessionStart`:** Injects a compact (`<= 600` tokens) live briefing covering current phase, active claims, open blockers, and recent handoffs.
- **`PostToolUse`:** Updates session heartbeats, records touched scopes, renews active claim TTL leases, and emits overlap warnings when two sessions touch the same scope.
- **`Stop`:** Updates session status on turn exit and prunes ephemeral read-only sessions.

## 3. CLI Quick Reference (`python .agents/scripts/project_memory.py`)

```bash
# Inspect current operational memory
python .agents/scripts/project_memory.py status
python .agents/scripts/project_memory.py status --json

# Claim a scope before non-trivial edits (TTL in minutes)
python .agents/scripts/project_memory.py claim --task "Implement clock fake" --scope "core/<crate>" --phase F1A --gate G2 --ttl 45
# Optional: attach explicit --conversation-id <id>

# Release a claim with outcome and next step
python .agents/scripts/project_memory.py release --claim-id <id> --outcome "Tests green" --next-step "Run Gate 3 audit"

# Track active blockers or audit findings
python .agents/scripts/project_memory.py blocker add --severity high --scope "core/<crate>" --summary "Short factual summary"
python .agents/scripts/project_memory.py blocker resolve --id <id> --resolution "Resolved in commit/check"

# Record a session handoff when pausing or completing work
python .agents/scripts/project_memory.py handoff --task "Scope summary" --outcome "What finished" --next-step "Next action" --phase "F1A"

# Update the project phase tracker
python .agents/scripts/project_memory.py set-phase --phase "F1A" --step "Current step" --next-step "Next step"

# Remove expired claims and stale session entries
python .agents/scripts/project_memory.py prune
```

Note: `--phase`, `--gate`, `--ttl`, and `--conversation-id` are optional on `claim`; `--phase` is optional on `handoff`. Valid blocker severities: `critical`, `high`, `medium`, `low`.

## 4. Multi-Agent Parallel Coordination Rules

1. **Read before editing:** Check the `SessionStart` briefing (or `.agents/state/STATUS.md`) before modifying any crate, worker, or Flutter module.
2. **Claim before non-trivial edits:** Run `claim` for the target scope (`core/<crate>`, `workers/<name>`, `client_flutter/lib/features/<name>`, etc.) before starting edits.
3. **Stop on overlap alerts:** If an overlap warning appears with another active chat, pause and coordinate with the user before editing conflicting files or switching git branches. To resolve an overlap cleanly: finish or revert the smaller slice on its own `feat/*` branch, merge into `develop` via PR (never push directly to `main`), release the claim, and let the peer session rebase/re-claim.
4. **Release and hand off cleanly:** Run `release` and log a concise `handoff` when finishing, pausing, or escalating work.

## 5. Security & Hygiene Rules

- **Never commit `.agents/state/`:** It is local operational state enforced by `.gitignore`.
- **Zero secrets or PII:** Never put secrets, tokens, BIP-39 seeds, PII, personal emails, private IPs, or raw private payloads in task descriptions, blockers, or handoffs (automatic redaction runs as defense-in-depth, not permission).
- **Strict ASCII hygiene:** Use plain `-` only; zero `U+2014` (em-dash), zero `U+2013` (en-dash), zero `U+2713` (check mark), and zero emojis.

## 6. Relationship to `nuka-code-docs` (Gate 5)

Live operational state in `.agents/state/` tracks active work across Gates 0-4. When Gate 5 completes:
1. Sync Git-versioned `docs/codebase/` via `nuka-code-docs` and pass `check_code_docs_sync.py`.
2. Record a `handoff` and/or `set-phase` update via `python .agents/scripts/project_memory.py` so Tier-2 memory stays aligned with the latest Gate 5 state.
