---
name: nuka-architect-orchestrator
description: >-
  Coordinates Nuka v5.4.0 system architecture, requirement traceability (62 IDs),
  ADR-001 through ADR-010 governance, 15-crate hexagonal DAG boundaries, 24 port
  traits, Spike Day-1 blocking gates, and the 6-Gate hybrid workflow sign-off.
  Use when scoping features, running Gate 0 contract reviews, validating crate
  dependencies, checking phase readiness (F0-F4.0), or resolving cross-domain
  architectural decisions.
---

# Nuka Architect Orchestrator (`nuka-architect-orchestrator`)

Owns architectural integrity, requirement traceability, crate DAG rules, and Gate 0 / final cross-gate sign-off across Nuka v5.4.0 (`Day-1 Spike 5/5 PASS`, `F0 DONE`, `F1A Step 1 DONE`).

## Scope and Boundaries

- **Owns:** 62 requirements (`27 RF`, `18 RNF`, `13 RLEG`, `4 RHW`), `ADR-001`..`ADR-010`, 15-crate DAG (`9 core/`, `4 packs/`, `2 bins/`), 24 exact `nuka-ports` traits, 5 orthogonal `nuka-infra-common` features, phase readiness (`Spike Day 1`, `F0`-`F4.0`), and Gate 0 contract definitions.
- **Does NOT own:** Writing production Rust/SQL/Python/Dart code (delegate to `nuka-rust-core`, `nuka-crypto-storage`, `nuka-ai-python-voice`, `nuka-flutter-client`, `nuka-ux-design-system`, `nuka-devsecops-infra`), auditing its own implementations, executing security reviews (`nuka-cybersecurity` / `nuka-compliance-licensing`), or authoring tests (`nuka-qa-testing`).

## Mandatory Workflow (Gate 0 and Sign-Off)

1. **Map Traceability First:** Link every task or change to exact `RF`/`RNF`/`RLEG`/`RHW` IDs, MoSCoW priority, target phase, and relevant `ADR-00X` using [requirements-matrix.md](./references/requirements-matrix.md) and [phase-gates-f0-f4.md](./references/phase-gates-f0-f4.md).
2. **Enforce Hexagonal Boundaries:** Verify crate placement, allowed dependency edges, feature isolation (`sku-personal`, `sku-b2b-f40`, `sku-b2c-f4x`, `nuka-infra-common` `default = []`), and exact `nuka-ports` trait signatures against [crate-dag-and-ports.md](./references/crate-dag-and-ports.md).
3. **Run Structural DAG Check:** Execute [check_crate_dag.py](./scripts/check_crate_dag.py) to validate crate count (`<= 15`), acyclicity, and banned transitive edges (`ort`, `reqwest`, `bip39`, `aws-lc-*`).
4. **Emit Gate 0 Contract:** Specify affected traits, API/WSS/DDL contracts, acceptance criteria, non-goals, and explicit `nuka-qa-testing` Gate 1 TDD inputs before handing off to implementation specialists.
5. **Respect 6-Gate Separation:** Confirm independent sign-offs from Gate 1 (TDD Red), Gate 2 (Specialist), Gate 3 (Security & Compliance), Gate 4 (QA & Red-Team), and Gate 5 (`nuka-code-docs`). Never self-approve Gate 2 work.
6. **ADR Amendment Protocol & Spike Gates:** Day-1 Spike (`5/5 PASS`) cleared entry into F1A. Any future deviation from `ADR-001`..`ADR-010` requires a documented amendment proposal (rationale, security/license impact, affected req IDs, Gate 3 review) before merging. Track active upstream blockers (`blk-89a688` SQLCipher `4.21.0->4.22.0`, `blk-780323` `ort rc.15->GA`) in `.agents/state/`.

## Reference Guides and Scripts

- [requirements-matrix.md](./references/requirements-matrix.md): All 62 requirements (`RF-01`..`RF-27`, `RNF-01`..`RNF-18`, `RLEG-01`..`RLEG-13`, `RHW-01`..`RHW-04`) with MoSCoW priority and phase mapping.
- [crate-dag-and-ports.md](./references/crate-dag-and-ports.md): Exact 15 crates, dependency DAG, 5 `nuka-infra-common` features, SKU flags, and all 24 `nuka-ports` traits.
- [phase-gates-f0-f4.md](./references/phase-gates-f0-f4.md): Spike Day-1 blocking gates, F0-F4.0 milestones, 6-Gate hybrid workflow, and `ADR-001`..`ADR-010` index.
- [check_crate_dag.py](./scripts/check_crate_dag.py): Python 3 workspace DAG validator (uses `cargo metadata` when `Cargo.toml` exists; reports pre-code status cleanly otherwise).

## Verification Checklist

- [ ] Every requirement ID referenced exists in Nuka v5.4.0 (62 total, zero orphans).
- [ ] Workspace stays at exact 15 crates (`9 core/` + `4 packs/` + `2 bins/`) with zero circular edges.
- [ ] `nuka-domain` has zero I/O; `nuka-ports` depends only on `nuka-domain`; `packs/` have zero mutual dependencies.
- [ ] `pack-domotics` is excluded from `sku-b2b-f40`; `c2pa`, `ota`, `otel` are gated off until F4.0 (`c2pa` has 0 `reqwest`/`openssl`).
- [ ] `prompts/*.txt` pinned in `models.lock.json` (`28` entries / `8` pinned) and `contracts/openapi.v1.json` generated via `nuka-server admin export openapi`.
- [ ] `0 ort` outside `nuka-tts-worker`; `0 reqwest` in `nuka-tts-worker`/`nuka-adapters-sqlcipher`/`c2pa`; `0 bip39` in `nuka-gpu-gateway`; `0 aws-lc-*` across all 15 crates.
- [ ] Independent agents hold Gate 1, Gate 3, Gate 4, and Gate 5 approvals.
