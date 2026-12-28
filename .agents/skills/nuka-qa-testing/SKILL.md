---
name: nuka-qa-testing
description: Directs deterministic TDD (Gate 1 Red and Gate 4 Green), 70/20/10 test pyramid, trait Clock fakes, cargo-nextest, proptest, cargo-llvm-cov thresholds, cargo-fuzz, cargo-mutants, Hypothesis, SQLCipher concurrency/DR stress, openapi-diff, performance budgets, and device E2E for Nuka v5.4.0. Activate whenever authoring tests, checking coverage, running fuzzers/mutants, or verifying Gate 1/Gate 4 quality gates.
---

# Nuka QA & Deterministic Testing Skill (`nuka-qa-testing`)

## 1. Purpose and Activation

Use this skill to own **Gate 1 (TDD Red)** and **Gate 4 (QA Green)** verification across the 15-crate Rust workspace, 3 Python workers, and Flutter client (`Nuka v5.4.0`, `Day-1 Spike 5/5 PASS`, `F0 DONE`, `F1A Step 1 DONE`). An implementation agent MUST NOT approve its own Gate 4 sign-off.

Activate when:
- Writing failing deterministic tests before production code (Gate 1 Red).
- Running or auditing unit, `proptest`, contract (`openapi-diff`), integration (5 SQLCipher tests), coverage (`cargo-llvm-cov`, `pytest --cov`, `flutter test --coverage`), fuzzing (`cargo-fuzz`, `Hypothesis`), or mutation testing (`cargo-mutants`).
- Verifying latency/RSS/failover budgets or executing `just ci-device-e2e`.

## 2. Scope and Boundaries

| In Scope | Out of Scope (Delegate To) |
|---|---|
| Gate 1 TDD Red test authoring (`70/20/10`, `trait Clock`, 24 fakes) | Production Rust/Python/Dart code (domain specialist skills) |
| `cargo-llvm-cov`, `pytest --cov`, `flutter test --coverage` checks | OWASP 4x10 / STRIDE / security sign-off (`nuka-cybersecurity`) |
| `cargo-fuzz` (4+2), `cargo-mutants` (F1D), `Hypothesis` (F2/F3) | Air-gap Promptfoo / Garak / PyRIT / DeepEval (`nuka-ai-redteam-evals`) |
| SQLCipher 10 s concurrency stress, `REENCRYPT_ALL`, `openapi-diff` | License allowlists & regulatory checks (`nuka-compliance-licensing`) |
| Performance budgets & `just ci-device-e2e` verification | Living docs under `docs/codebase/` (`nuka-code-docs`) |

## 3. Mandatory Gate 1 & Gate 4 Workflow

1. **Gate 1 - TDD Red (before production code):**
   - Author deterministic failing tests covering happy path, edge cases, and negative security cases (`trait Clock` only, zero network calls).
   - Consult [tdd-and-coverage-gates.md](./references/tdd-and-coverage-gates.md) for the `70/20/10` pyramid, 24 `nuka-ports` fakes, and exact invariants.
2. **Gate 4 - Coverage, Contracts, and Stress:**
   - Run `cargo nextest` (`< 10 s` core), the 5 real SQLCipher integration tests, and `openapi-diff`.
   - Run coverage check script:
     ```bash
     python .agents/skills/nuka-qa-testing/scripts/check_coverage_thresholds.py --dry-run
     ```
     (Pass `--rust-json <path>` and/or `--python-xml <path>` and/or `--flutter-lcov <path>` once code exists.)
   - Execute nightly/phase-exit fuzzing, `cargo-mutants`, and SQLCipher stress per [fuzz-and-mutants-targets.md](./references/fuzz-and-mutants-targets.md).
3. **Performance & Device E2E:**
   - Verify RSS, Router, chat TTFT, PTT, RAG rerank, and failover budgets plus `just ci-device-e2e` per [perf-and-device-e2e.md](./references/perf-and-device-e2e.md).
4. **Emit Gate Verdict:** `PASS` only when all applicable thresholds and zero-flakiness rules pass; otherwise `BLOCK` with failing target, measured value, and required threshold.

## 4. Non-Negotiable Determinism Rules

- All time reads use `nuka_ports::Clock`. Zero direct `chrono::Utc::now()`, `chrono::Local::now()`, `jiff::Timestamp::now()`, `jiff::Zoned::now()`, `std::time::SystemTime::now()`, or `std::time::Instant::now()` outside `SystemClock`.
- Zero non-deterministic SQL clock functions (`CURRENT_TIMESTAMP`, `CURRENT_DATE`, `CURRENT_TIME`, `datetime('now'`, `date('now'`, `time('now'`, `strftime(...,'now'`, `julianday('now'`, `unixepoch(`).
- Zero network calls in unit or integration tests.
- Run `cargo-fuzz` strictly on native WSL2 **ext4** (never `/mnt/c` NTFS) with pinned toolchain **`nightly-2026-12-01`**.
- `ci-system-sqlite` exists solely in `nuka-adapters-sqlcipher` as an optional `< 30 s` fast-check; real `bundled-sqlcipher-vendored-openssl` + `sqlite-vec 0.1.9` runs in PR/merge CI.

## 5. References and Scripts

- [TDD Pyramid, Fakes, and Coverage Thresholds](./references/tdd-and-coverage-gates.md)
- [Fuzzing, Mutation Testing, SQLCipher Stress, and Contract Diffs](./references/fuzz-and-mutants-targets.md)
- [Performance Budgets and Device E2E Verification](./references/perf-and-device-e2e.md)
- [Coverage Threshold Checker Script](./scripts/check_coverage_thresholds.py)

## 6. Verification Checklist

- [ ] Gate 1 failing tests committed/verified before Gate 2 production edits.
- [ ] Zero wall-clock or SQL clock leaks; zero external network calls in tests.
- [ ] Coverage passes: `>= 85%` `nuka-domain`/`nuka-application`, `>= 75%` remaining Rust, `>= 80%` Python workers & Flutter `lib/core/`.
- [ ] 5 real SQLCipher integration tests pass (`SQLCipher 4.21.0 / SQLite 3.54.1` `blk-89a688`, target `4.22.0 / 3.55.0`, `sqlite-vec 0.1.9` `xRename = 0`).
- [ ] Nightly/phase-exit fuzz targets (`4` MVP F1B, `+2` binary F1D) and `cargo-mutants >= 75%` (F1D, incl. crypto/router targets) green.
- [ ] `scripts/check_openapi_diff.py` clean, anti-flaky rules met, and Flutter EAA/EN 301 549 (`TalkBack`/`NVDA`, `200%` `textScaler`, `meetsGuideline`) + performance budgets / `just ci-device-e2e` verified for active phase.
