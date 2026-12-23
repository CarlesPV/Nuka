# 62-Requirement Traceability Matrix Template & Drift Checklist (Nuka v5.4.0)

Source of truth: `docs/02_Documento_de_Requisitos.md` section 8.1 (**62 exact requirements**: 27 `RF` + 18 `RNF` + 13 `RLEG` + 4 `RHW`, zero orphans).

## 1. Compact Matrix Template (`docs/codebase/TRACEABILITY.md`)

Use these exact columns and short status enums (`PRE-CODE`, `RED`, `IMPL`, `G3-PASS`, `G4-PASS`, `VERIFIED`, `DEFERRED`):

```markdown
| ID | Pri | Phase | Source Files | Test Paths | Gate Status | Notes |
|---|---|---|---|---|---|---|
| RF-01 | M | F1A | `-` | `-` | `PRE-CODE` | Router ES/EN, ContextBudget, strip `<think>` |
| ... | ... | ... | ... | ... | ... | ... |
```

## 2. Exact 62 Requirement ID Inventory (Zero-Orphan Verification)

- **Functional (`RF-01` to `RF-27`, 27 IDs):**
  `RF-01`, `RF-02`, `RF-03`, `RF-04`, `RF-05`, `RF-06`, `RF-07`, `RF-08`, `RF-09`, `RF-10`, `RF-11`, `RF-12`, `RF-13`, `RF-14`, `RF-15`, `RF-16`, `RF-17`, `RF-18`, `RF-19`, `RF-20`, `RF-21`, `RF-22`, `RF-23`, `RF-24`, `RF-25`, `RF-26`, `RF-27`
- **Non-Functional (`RNF-01` to `RNF-18`, 18 IDs):**
  `RNF-01`, `RNF-02`, `RNF-03`, `RNF-04`, `RNF-05`, `RNF-06`, `RNF-07`, `RNF-08`, `RNF-09`, `RNF-10`, `RNF-11`, `RNF-12`, `RNF-13`, `RNF-14`, `RNF-15`, `RNF-16`, `RNF-17`, `RNF-18`
- **Legal & Compliance (`RLEG-01` to `RLEG-13`, 13 IDs):**
  `RLEG-01`, `RLEG-02`, `RLEG-03`, `RLEG-04`, `RLEG-05`, `RLEG-06`, `RLEG-07`, `RLEG-08`, `RLEG-09`, `RLEG-10`, `RLEG-11`, `RLEG-12`, `RLEG-13`
- **Hardware, Language, Network & UX (`RHW-01` to `RHW-04`, 4 IDs):**
  `RHW-01`, `RHW-02`, `RHW-03`, `RHW-04`

Total: `27 + 18 + 13 + 4 = 62`.

## 3. Drift Detection Checklist Against `docs/01..04`

Run at every Gate 5 sync and before closing any phase:

- [ ] **Spec Version Match:** All `docs/codebase/` headers reference `v5.4.0` (or explicitly document a post-Spike ADR amendment).
- [ ] **Crate Count & DAG:** Workspace still matches 15 crates (`9 core` + `4 packs` + `2 bins`) and 24 `nuka-ports` traits.
- [ ] **Feature Boundary Parity:** `nuka-infra-common` keeps 5 features (`crypto`, `http-client`, `c2pa`, `ota`, `otel`); `ci-system-sqlite` exists only in `nuka-adapters-sqlcipher`; `sku-b2b-f40` excludes `pack-domotics`.
- [ ] **Endpoint & Event Parity:** Every route/WSS event documented in `docs/codebase/` matches `openapi.json` and `docs/03_Documento_de_Arquitectura.md` section 6.
- [ ] **DDL Parity:** Table counts (`21+6` + `2+2` virtual tables), `user_version`, triggers, and `CHECK` constraints match live `0001_*.sql` migrations and `docs/03` section 5.
- [ ] **Threshold & SLA Parity:** Coverage (`85/75/80`), RSS (`<= 192 MiB`), latency budgets, `restic` retention (`14 d`/`30 d`), and CVE SLAs match `docs/02`, `docs/04`, and `SECURITY.md`.
- [ ] **Zero Stale Paths:** Every file path referenced in `docs/codebase/` actually exists (or is explicitly labeled `PRE-CODE` / `PLANNED`).
- [ ] **Zero Forbidden Characters:** `docs/codebase/` passes `U+2014`, `U+2013`, `U+2713`, and emoji checks.
