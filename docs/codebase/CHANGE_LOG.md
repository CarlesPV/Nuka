# Nuka v5.4.0 Codebase Change Log

Reverse-chronological log of Gate 5 synced changes under `docs/codebase/`.

## 2026-12-25 - Phase 0 Bootstrap & Day-1 Spike (`feat/f0-bootstrap`)

- **Requirements:** `RNF-05`, `RNF-07`, `RNF-08`, `RNF-09`, `RNF-10`, `RNF-12`, `RNF-13`, `RNF-14`, `RNF-15`, `RNF-16`, `RLEG-01`, `RLEG-02`, `RLEG-04`, `RLEG-05`, `RLEG-10`, `RHW-01`, `RHW-02`, `RHW-03`
- **Summary:**
  - Scaffolded full 15-crate hexagonal Rust workspace (`core/`, `packs/`, `bins/`), 3 isolated Python `uv` workers (`workers/`), and native Flutter client (`client_flutter/`).
  - Implemented F0 foundations in `nuka-domain` (`ScopedUserCtx`, `LanguageCode`, `RiskLevel`, monotonic `TaintState`, `validate_cloud_byo_allowed`), `nuka-ports` (24 exact port traits + `FakeClock`), `nuka-infra-common` (`nuka-<domain>-v1\0` tags, `Redacted<T>`, `SafeHttpProfile`, `SystemClock`), and `nuka-server` (`admin` CLI stub + `hexagonal_dag.rs` test).
  - Recorded Day-1 Spike empirical results in `SPIKE_LOG.md` (SQLCipher `4.21.0` + `sqlite-vec 0.1.9` PASS, `docling-slim` clean fallback activated, `models.lock.json` 23 entries schema PASS, WSL2 sandbox PASS, LLM/SSM canary script ready).
  - Configured 4-tier CI (`.github/workflows/ci.yml` incl. `sku-b2c-f4x` clippy/check), `justfile`, `deny.toml` (`18/18` `cargo-deny 0.22.3` PASS with pinned `sqlcipher-src@421.0.0`/`422.0.0`), hardened opt-in BYO `docker-compose.yml` (digest-pinned `ntfy v2.39.0` TLS `:2586` `deny-all`, `valkey 8.1-alpine` ACL on `internal: true`, `searxng` `read_only` + `tmpfs`), fail-closed `verify_session_token` in Python workers, hygiene scripts (`scripts/verify_py_licenses.py` passing on all 3 runtime workers), and initialized `docs/codebase/` AI-first living Markdown registry (5 root docs, 15 crate cards, 3 worker cards, 7 Flutter cards).
- **Gate Status:** Gate 0-4 passed for F0 scaffold (independent Gate 3/4 re-audit PASS; LLM live Spike pending); Gate 5 synced via `check_code_docs_sync.py`.
- **Breaking Changes:** None (initial bootstrap).
