---
name: nuka-compliance-licensing
description: Audits Nuka v5.4.0 intellectual property, PolyForm Noncommercial 1.0.0 licensing, brand All Rights Reserved exclusions, MPL-2.0 allowlist, banned dependencies/copyleft, commercial SBOM boundaries, and EU/ES regulatory compliance (RGPD/LOPDGDD, EU AI Act Reg. 2026/1744, CRA Reg. 2024/2847, PLD 2024/2853, Google Play, Windows 11, EAA). Activate during Gate 3 compliance audits, dependency additions, NOTICE/deny.toml updates, or F2/F4.0 legal readiness checks.
---

# Nuka Compliance & Licensing Skill (`nuka-compliance-licensing`)

## 1. Purpose and Activation

Use this skill to perform independent **Gate 3** licensing and regulatory compliance audits for Nuka (`v5.4.0`, `Day-1 Spike 5/5 PASS`, `F0 DONE`, `F1A Step 1 DONE`). An implementation agent MUST NOT approve its own compliance audit.

Activate when:
- Adding or updating any Rust crate, Python package (`uv.lock`), Dart package (`pubspec.lock`), JS eval tool, ML model, or binary asset.
- Modifying `LICENSE`, `COMMERCIAL_LICENSE.md`, `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, `deny.toml`, or `verify_py_licenses.py`.
- Reviewing features touching personal data (RGPD/LOPDGDD), meetings/diarization, `tier:cloud_byo`, AI transparency/watermarking (EU AI Act), OTA/CE dossier (CRA), PLD, EAA, or store packaging (Google Play / Microsoft Store).

## 2. Scope and Boundaries

| In Scope | Out of Scope (Delegate To) |
|---|---|
| `PolyForm NC 1.0.0`, brand exclusion, closed PRs, `NOTICE` | Technical crypto/SQLCipher implementation (`nuka-crypto-storage`) |
| Permissive allowlist, `MPL-2.0 §3.2` exact allowlist, banned deps | OWASP 4x10 / STRIDE / SSRF / secret audits (`nuka-cybersecurity`) |
| SBOM commercial scope (excluding BYO `SearXNG` and `evals/`/`tools/`) | CI execution, `cargo-fuzz`, coverage thresholds (`nuka-qa-testing`) |
| RGPD/LOPDGDD, AI Act `2026/1744`, CRA, PLD, EAA, store rules | Living codebase registry sync (`nuka-code-docs`) |

## 3. Mandatory Gate 3 Compliance Workflow

1. **Verify Own License & Legal Root Files:** Run the deterministic verifier:
   ```bash
   python .agents/skills/nuka-compliance-licensing/scripts/verify_licenses_and_notice.py
   ```
2. **Audit Dependencies & Model Licenses:** Cross-check every added/changed dependency, binary library, and model against [license-allowlist-and-bans.md](./references/license-allowlist-and-bans.md).
   - Confirm `cargo-deny >= 0.22.3` runs with global flags (`--manifest-path`, `--no-default-features`, `--features`) **before** `check`.
   - Confirm `0 aws-lc-sys`, `0 aws-lc-fips-sys`, `0 aws-lc-rs`, and `0` unapproved `MPL-2.0` packages.
   - Confirm `verify_py_licenses.py` scans the 3 clean runtime `workers/<w>/.venv` directories (`uv sync --locked --no-dev`).
3. **Audit Regulatory Controls:** For data, AI, meeting, export, OTA, or store changes, verify every applicable row in [rgpd-ai-act-cra-checklist.md](./references/rgpd-ai-act-cra-checklist.md).
4. **Verify Commercial SBOM Exclusion:** Confirm BYO external `SearXNG` (`AGPL-3.0`) + `Valkey` (`BSD-3-Clause`) and dev-only `evals/` / `tools/` never enter the commercial SBOM.
5. **Issue Gate 3 Verdict:** Output `PASS` (zero licensing/legal blockers) or `BLOCK` (exact violating crate/module/clause, license or legal article, and remediation path).

## 4. Non-Negotiable Red Lines

- **Zero viral copyleft** in distributable artifacts: no `AGPL`, `GPL`, static `LGPL`, `CC-BY-NC`, `CC-BY-SA`, or `CC-BY` (e.g., `parakeet-tdt-0.6b-v3`).
- **`MPL-2.0 §3.2` exact allowlist only:** Rust `13 symphonia-*` crates pinned `=0.6.1` (`default-features = false`); Python `certifi`, `tqdm` (`MPL-2.0 AND MIT`), `pathspec`.
- **Zero `aws-lc-*`** across all 15 Rust crates; crypto provider is strictly `ring` + vendored OpenSSL `3.x`.
- **Zero monetization & zero external PRs** during F0-F3 pre-commercial phase; brand/mascot assets (`assets/branding_v3/`, `design/`) remain **All Rights Reserved**.
- **Privacy defaults:** `tenants.diarization_enabled = 0` until Art. 9 DPIA; zero indefinite WORM backups (`restic` `14 d` personal / `30 d` B2B + `NUKT` replay).

## 5. References and Scripts

- [License Allowlist, MPL-2.0 §3.2, Bans, and SBOM Scope](./references/license-allowlist-and-bans.md)
- [RGPD, EU AI Act, CRA, PLD, EAA, and Store Checklist](./references/rgpd-ai-act-cra-checklist.md)
- [Legal Files & Dependency Ban Verifier Script](./scripts/verify_licenses_and_notice.py)

## 6. Verification Checklist

- [ ] `verify_licenses_and_notice.py` exits `0` with zero placeholders and zero banned deps.
- [ ] All Rust/Python/Dart/model additions match the permissive or exact `MPL-2.0` allowlist.
- [ ] `NOTICE` reflects `MPL-2.0 §3.2` source offer, brand exclusion, and third-party notices.
- [ ] `deny.toml` targets only `x86_64-unknown-linux-gnu` + `aarch64-linux-android` (`unsound = "all"`).
- [ ] Applicable RGPD/LOPDGDD, AI Act `2026/1744`, CRA, PLD, EAA, and store rules satisfied.
- [ ] `SearXNG`, `Valkey`, `evals/`, and `tools/` verified excluded from commercial SBOM.
