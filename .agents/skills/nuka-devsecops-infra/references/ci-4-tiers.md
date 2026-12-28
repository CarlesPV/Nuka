# 4-Tier CI/CD Pipeline, `cargo-deny`, and CycloneDX SBOM

Nuka uses a public noncommercial repository (`PolyForm Noncommercial 1.0.0`), giving unlimited free GitHub Actions Linux runners (0 GPU). All actions are pinned by **full commit SHA**, and the container image is pinned by **digest** (`ubuntu:26.04`).

## The 4 Complementary CI Tiers

| Tier | Environment | Target Time | Core Scope |
| :--- | :--- | :--- | :--- |
| **1 - Cloud GH Actions** | `runs-on: ubuntu-24.04`, `container: ubuntu:26.04@sha256:...` (`persist-credentials: false`) | PR / merge | 4 path-scoped jobs: (1) Rust 15 crates + DAG + **real SQLCipher `4.21.0`** (`blk-89a688`) + `llvm-cov` (core); (2) Python `3.14.x` `ruff`/`mypy`/`bandit`/`uv audit`/`verify_py_licenses.py` (3 runtime `.venv`); (3) JS `evals/package-lock.json` `npm audit`/`osv-scanner`; (4) Flutter `3.50.4`/`Dart 3.14.4` `analyze`/tests/WCAG 2.2/token parity/zero inline `<script>`. |
| **2 - Local Pre-Push** | `just ci-pre-push` (WSL2 `Ubuntu 26.04 LTS` ext4 + `sccache`) | `< 2-3 min` | `x86_64-unknown-linux-gnu` build (15 crates, real SQLCipher `4.21.0` `blk-89a688` + `sqlite-vec 0.1.9`), `cargo deny`, `cargo nextest` + `proptest`, fast SQLCipher tests, SQL clock lint, `verify_py_licenses.py`, OpenAPI 3.1 diff (`utoipa 6.0.0` -> `scripts/check_openapi_diff.py`). *Excludes `cargo-llvm-cov` and multi-GB `verify_models_lock.py`.* |
| **3 - Local Nightly / Pre-Release** | `just ci-nightly` (WSL2 ext4 + CUDA `/dev/dxg`, exclusive profile) | Nightly / phase gate | Full 15-crate `cargo-llvm-cov` (`85%` domain/app, `75%` rest), `verify_models_lock.py` (SHA-256 + magic headers), SQLCipher 10 s stress + `REENCRYPT_ALL`, `cargo-fuzz` (`nightly-2026-12-01`, 4 MVP + 2 F1D), `cargo-mutants` (`nuka-domain` F1D `>= 75%`), `Hypothesis` (F2/F3), `bwrap`/AppArmor/cgroup tests, `cargo-geiger`, `trivy`, `readelf -l` (16 KB), SBOM CycloneDX, DeepEval, `run_redteam_wsl_airgap.sh` (`nightly-fast` 40 / `pre-release` 80), Garak `<= 5%`, release DAST (`404` on `/test/agent-turn` and `/v1/chat/completions`, mTLS `:8444`). |
| **4 - Physical Device E2E** | `just ci-device-e2e` | On demand / milestone | Physical Android 12+ (11+ product min) QR/SAS/`server_confirm_otp`, offline X.509 + TUF CRL, `ES256` DER low-S, `UnifiedPush/ntfy`, `Silero VAD` PTT/barge-in, `< 500 ms` revoke, encrypted offline cache, `FLAG_SECURE`, MASVS; Win11 24H2+ Flutter desktop (CNG/TPM 2.0 `ES256`). |

*(Native Windows 11 24H2+ Flutter desktop builds run in a separate client-only job.)*

## `cargo-deny >= 0.22.3` Exact Flag Rule

**CRITICAL:** `--manifest-path`, `--no-default-features`, `--features`, and `--all-features` are global root options and **MUST ALWAYS precede `check`**.

```bash
# Separate SKU checks on nuka-server (never pass sqlcipher features here)
cargo deny --manifest-path core/nuka-server/Cargo.toml --no-default-features --features sku-personal check
cargo deny --manifest-path core/nuka-server/Cargo.toml --no-default-features --features sku-b2b-f40 check
cargo deny --manifest-path core/nuka-server/Cargo.toml --no-default-features --features sku-b2c-f4x check

# nuka-infra-common: crypto,http-client in F0-F3; --all-features in F4.0 / weekly
cargo deny --manifest-path core/nuka-infra-common/Cargo.toml --no-default-features --features crypto,http-client check

# nuka-adapters-sqlcipher: real SQLCipher and optional fast-check
cargo deny --manifest-path core/nuka-adapters-sqlcipher/Cargo.toml --no-default-features --features bundled-sqlcipher-vendored-openssl,fts5,sqlite-vec check
cargo deny --manifest-path core/nuka-adapters-sqlcipher/Cargo.toml --no-default-features --features ci-system-sqlite check

# Remaining crates
for p in core/nuka-domain core/nuka-ports core/nuka-application \
         core/nuka-adapters-ai core/nuka-adapters-mcp core/nuka-adapters-push \
         packs/pack-personal packs/pack-search packs/pack-domotics packs/pack-corporate \
         bins/nuka-tts-worker bins/nuka-gpu-gateway; do
  cargo deny --manifest-path "$p/Cargo.toml" check
done
```

Key `deny.toml` rules: targets `x86_64-unknown-linux-gnu` and `aarch64-linux-android` (no `windows-msvc`), `unsound = "all"`, ban `aws-lc-sys` / `aws-lc-fips-sys` / `aws-lc-rs`, nominal `MPL-2.0` allowlist pinned to 13 `symphonia-*` crates `version = "=0.6.1"` (incl. **`symphonia-common`**), plus scoped `sqlcipher-src@421.0.0`/`422.0.0` `["blessing", "WTFPL"]` exception.

## Supply-Chain & Hygiene Checks (Tier 1)

- `.cargo/config.toml`: `[registry] global-min-publish-age = "7 days"` (`rustc 1.100.1`, `7 days` cooldown).
- Containers/services pinned: `Ubuntu 26.04 LTS`, `Valkey >= 9.2.2` (`9.2.2-alpine`), `ntfy v2.39.0`, `persist-credentials: false` on every `actions/checkout`.
- `cargo audit` + `gitleaks` + `0 U+2014 / 0 U+2013 / 0 U+2713 / 0 emojis` in `docs/`, `design/`, `assets/`.
- Separate `cargo clippy -p`, `cargo check -p`, and `cargo tree -e features --manifest-path` per crate and SKU.
- Python lockfiles: 3 isolated `.venv` groups (`tools/.venv`, `evals/.venv`, and 3 runtime `workers/<w>/.venv`) managed by `pyproject.toml` + `uv.lock` + `uv sync --locked --no-dev`; audit via `uv export --frozen --format requirements.txt` -> `pip-audit --strict` / `uv audit` and `scripts/verify_py_licenses.py`.

## CycloneDX SBOM Generation

Generate per distributable SKU (excluding BYO `SearXNG`/`Valkey`, `evals/`, and `tools/`):

```bash
# Rust SKU SBOM (B2B F4.0 excludes pack-domotics)
cargo cyclonedx --manifest-path core/nuka-server/Cargo.toml \
  --no-default-features --features sku-b2b-f40 --format json

# Python runtime worker SBOMs
uv export --locked --no-dev --format cyclonedx1.5

# Cross-lockfile / Flutter verification
syft . -o cyclonedx-json
```
