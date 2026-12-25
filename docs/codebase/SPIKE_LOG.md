# Nuka v5.4.0 Day-1 Spike Log

- **Date:** `2026-12-25`
- **Branch:** `feat/f0-bootstrap`
- **Host:** `dev-laptop-8845hs` (AMD Radeon 780M, 31.3 GB RAM)
- **Environment:** WSL2 `Ubuntu 26.04.1 LTS`, kernel `6.18.58.1-microsoft-standard-WSL2`

## Summary Table

| # | Gate | Status | Key Outcome |
|---|---|---|---|
| 1 | SQLCipher + `sqlite-vec` + `ring` Linkage | `PASS` (upstream CVE note) | `SQLCipher 4.21.0 community`, `SQLite 3.54.1`, `sqlite-vec v0.1.9`, 3-key `vec0 int8[768]` PASS, `0 aws-lc-*` |
| 2 | VRAM + SSM Canary Bleed + Jinja Audit | `PENDING_LLM_RUN` | Probe ready in `scripts/spike_day1_llm.sh` (`--dry-run` verified) |
| 3 | `docling-slim` Zero-PyTorch & Native-Lib Check | `FALLBACK_ACTIVATED` | Clean fallback base in `workers/doc_ingest_worker_py` (0 CVEs, 0 LGPL, 0 FFmpeg, 0 torch) |
| 4 | Initial `models.lock.json` | `PASS_SCHEMA_PENDING_WEIGHTS` | 23 artifact entries validated; real SHA-256 pending download |
| 5 | WSL2 `Ubuntu 26.04.1 LTS` Sandbox & Toolchain | `PASS` | `bwrap 0.11.1`, `unshare -r -n`, `cgroup2fs`, `systemd` PID 1, `ulimit -l = 65536` |

## 1. SQLCipher + `sqlite-vec` + `ring` Linkage (`PASS with upstream tracking note`)

- **Rust crate linkage:** `rusqlite 0.44.0` (`bundled-sqlcipher-vendored-openssl`) compiles `sqlcipher-src v421.0.0+sqlcipher-4.21.0-sqlite-3.54.1-libtomcrypt-1.18.2` + `openssl-src v400.1.0+4.1.0`.
- **Runtime versions:** `SQLCipher 4.21.0 community`, `SQLite 3.54.1`, `sqlite-vec v0.1.9` stable.
- **Upstream tracking note:** `sqlcipher-src 422.0.0` / `SQLite 3.55.0` patching `CVE-2026-119374` is published on crates.io pending `libsqlite3-sys` bump. Track for immediate upgrade once released.
- **PRAGMAs & limits verified:** `auto_vacuum = 2 (INCREMENTAL)`, `temp_store = 2 (MEMORY)`, `sqlite3_soft_heap_limit64 = 100663296` (96 MiB).
- **FTS5 & secure delete:** `FTS5 unicode61 remove_diacritics 2 + secure-delete=1` built-in under `bundled-sqlcipher-vendored-openssl` (no separate `fts5` Cargo feature in `rusqlite 0.44.0`; `fts5 = []` no-op marker kept in `core/nuka-adapters-sqlcipher/Cargo.toml`).
- **Vector partitioning:** `vec0 int8[768]` with 3rd `PARTITION KEY` (`tenant_id`, `owner_user_id`, `namespace`) = **PASS**.
- **On-disk encryption:** Verified (`DB_ENCRYPTED_ON_DISK=true`).
- **Supply chain & licensing:** `0 aws-lc-*`. Native `global-min-publish-age = "7 days"` in `rustc 1.100.1` actively rejected `tokio 1.55.0` (< 7 days) -> pinned `tokio = "1.54.2"`. `symphonia =0.6.1` resolves `symphonia-common@0.6.1` instead of `symphonia-utils-xiph`. `sqlcipher-src` SPDX `"MIT AND BSD-3-Clause AND blessing AND WTFPL"` added as scoped exception in `deny.toml`.
- **Audit result:** `18/18` `cargo-deny 0.22.3` checks **PASS**.

## 2. VRAM + SSM Canary Bleed + Jinja Audit (`PENDING_LLM_RUN`)

- Reproducible probe implemented in `scripts/spike_day1_llm.sh` (`--dry-run` verified).
- Step-by-step setup guide for `dev-laptop-8845hs` (Vulkan) and `dev-win-rtx3060ti` (CUDA): `docs/guides/spike_day1_llm_setup.md`.
- Awaiting local `llama-server` + `Qwen3.5-4B Q4_K_M` download on `dev-win-rtx3060ti` or `dev-laptop-8845hs` Vulkan.
- Must record: peak VRAM (`-c 4096` vs `-c 8192`, budget `<= 5.2 GB`), SSM/Gated DeltaNet canary bleed after `POST /slots/{i}?action=erase`, `enable_thinking` toggle, `<think>` strip, and Jinja GGUF SHA-256.

## 3. `docling-slim` Zero-PyTorch & Native-Lib Check (`FALLBACK_ACTIVATED`)

- `docling-slim` resolves on `CPython 3.14.4` with `0 torch`.
- **Blocking transitive issues found:**
  - `feat-ocr-rapidocr-onnx` (`rapidocr==3.10.1`) pulls `opencv-python-headless==5.1.0.95` bundling banned FFmpeg libs (`libavcodec`, `libavformat`, `libavutil`, `libswscale`, `libswresample`).
  - `docling-slim[convert-core,format-pdf]` pulls `scipy==1.18.1` bundling `LGPL-2.1-or-later` `libquadmath*.so`.
  - `docling-parse` pulls `pillow==13.0.0` (`CVE-2026-137940`, unpatched).
- **Mitigation activated:** Formal clean fallback base configured in `workers/doc_ingest_worker_py/pyproject.toml`: `pypdfium2`, `onnxruntime`, `charset-normalizer`, `numpy`, `pyclipper`, `pydantic`, `shapely` -> **0 CVEs, 0 LGPL, 0 FFmpeg, 0 torch**.
- **Bonus probe (`sherpa-onnx==2.0.4`):** Clean `Apache-2.0` `cp314` wheel, but `.so` contains `'espeak'` strings -> deferred to F2 pending symbol/license audit.

## 4. Initial `models.lock.json` (`PASS_SCHEMA_PENDING_WEIGHTS`)

- 23 artifact entries validated by `scripts/verify_models_lock.py --allow-pending` and `verify_models_lock_and_venvs.py`.
- Real SHA-256 and magic-header digests will be populated when model weights are downloaded.

## 5. WSL2 `Ubuntu 26.04.1 LTS` Sandbox & Toolchain (`PASS`)

- `bwrap 0.11.1` (`--unshare-net --cap-drop ALL`): **PASS**.
- `unshare -r -n true` (0 Admin): **PASS**.
- `cgroup2fs` unified v2 active: **PASS**.
- `systemd` PID 1 running: **PASS**.
- `ulimit -l = 65536` (`64 MiB` = `LimitMEMLOCK=64M`): **PASS**.
- AppArmor: disabled in WSL2 kernel (`N`); `/etc/apparmor.d/bwrap-userns-restrict` override required on native Ubuntu 26.04 LTS hosts.
- `user-1000.slice`: `Delegate=no` (unit drop-in documented in `scripts/setup_wsl2_dev.sh`).
