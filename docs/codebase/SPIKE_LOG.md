# Nuka v5.4.0 Day-1 Spike Log

- **Date:** `2026-12-25`
- **Branches:** `feat/f0-bootstrap` (Gates 1, 3, 4, 5), `feat/spike-day1-llm` (Gate 2 + Gate 4 pinning)
- **Hosts:** `dev-laptop-8845hs` (AMD Radeon 780M, 31.3 GB RAM) and `dev-win-rtx3060ti` (NVIDIA GeForce RTX 3060 Ti 8192 MiB, 32 GB host RAM)
- **Environment:** WSL2 `Ubuntu 26.04.1 LTS`, CUDA Toolkit `12.4.131` (`sm_86`, host compiler `g++-13`)

## Summary Table

| # | Gate | Status | Key Outcome |
|---|---|---|---|
| 1 | SQLCipher + `sqlite-vec` + `ring` Linkage | `PASS` (upstream CVE note) | `SQLCipher 4.21.0 community`, `SQLite 3.54.1`, `sqlite-vec v0.1.9`, 3-key `vec0 int8[768]` PASS, `0 aws-lc-*` |
| 2 | VRAM + SSM Canary Bleed + Jinja Audit | `PASS` | `Qwen3.5-4B Q4_K_M` + `mmproj-Q8_0` on RTX 3060 Ti (`llama.cpp 1.2.0-dev+26d4e03` CUDA): `4137 MiB` (`-c 4096`), `4253 MiB` (`-c 8192`, `<= 5.2 GB`); `erase_ok_mode=body_model` with `0500` `--slot-save-path`; `canary_leaked=false`; `enable_thinking` toggle PASS; Jinja audited & pinned |
| 3 | `docling-slim` Zero-PyTorch & Native-Lib Check | `FALLBACK_ACTIVATED` | Clean fallback base in `workers/doc_ingest_worker_py` (0 CVEs, 0 LGPL, 0 FFmpeg, 0 torch) |
| 4 | Initial `models.lock.json` | `PASS_SPIKE_PINNED` | 28 artifact entries validated (`8` pinned incl. `3` Day-1 Spike artifacts + `5` `prompts/*.txt`, `20` pending) |
| 5 | WSL2 `Ubuntu 26.04.1 LTS` Sandbox & Toolchain | `PASS` | `bwrap 0.11.1`, `unshare -r -n`, `cgroup2fs`, `systemd` PID 1, `ulimit -l = 65536` (verified on both `dev-laptop-8845hs` and `dev-win-rtx3060ti`) |

## 1. SQLCipher + `sqlite-vec` + `ring` Linkage (`PASS with upstream tracking note`)

- **Rust crate linkage:** `rusqlite 0.44.0` (`bundled-sqlcipher-vendored-openssl`) compiles `sqlcipher-src v421.0.0+sqlcipher-4.21.0-sqlite-3.54.1-libtomcrypt-1.18.2` + `openssl-src 300.6.1+3.6.3`.
- **Runtime versions:** `SQLCipher 4.21.0 community`, `SQLite 3.54.1`, `sqlite-vec v0.1.9` stable.
- **Upstream tracking note:** `sqlcipher-src 422.0.0` / `SQLite 3.55.0` patching `CVE-2026-119374` is published on crates.io pending `libsqlite3-sys` bump. Track for immediate upgrade once released.
- **PRAGMAs & limits verified:** `auto_vacuum = 2 (INCREMENTAL)`, `temp_store = 2 (MEMORY)`, `sqlite3_soft_heap_limit64 = 100663296` (96 MiB).
- **FTS5 & secure delete:** `FTS5 unicode61 remove_diacritics 2 + secure-delete=1` built-in under `bundled-sqlcipher-vendored-openssl` (no separate `fts5` Cargo feature in `rusqlite 0.44.0`; `fts5 = []` no-op marker kept in `core/nuka-adapters-sqlcipher/Cargo.toml`).
- **Vector partitioning:** `vec0 int8[768]` with 3rd `PARTITION KEY` (`tenant_id`, `owner_user_id`, `namespace`) = **PASS**.
- **On-disk encryption:** Verified (`DB_ENCRYPTED_ON_DISK=true`).
- **Supply chain & licensing:** `0 aws-lc-*`. Native `global-min-publish-age = "7 days"` in `rustc 1.100.1` actively rejected `tokio 1.55.0` (< 7 days) -> pinned `tokio = "1.54.2"`. `symphonia =0.6.1` resolves `symphonia-common@0.6.1` instead of `symphonia-utils-xiph`. `sqlcipher-src` SPDX `"MIT AND BSD-3-Clause AND blessing AND WTFPL"` added as scoped exception in `deny.toml`.
- **Audit result:** `18/18` `cargo-deny 0.22.3` checks **PASS**.

## 2. VRAM + SSM Canary Bleed + Jinja Audit (`PASS` - `dev-win-rtx3060ti` CUDA)

- **Runtime built:** `llama.cpp` `1.2.0-dev+26d4e03` (`UI b13714`, compiled outside repo at `~/tools/llama.cpp` with `-DGGML_CUDA=ON -DCMAKE_CUDA_ARCHITECTURES=86 -DCMAKE_CUDA_HOST_COMPILER=/usr/bin/g++-13`, CUDA Toolkit `12.4.131`).
- **Artifacts verified (`ggml-org/Qwen3.5-4B-GGUF`, `Apache-2.0`):**
  - `models/Qwen3.5-4B-Q4_K_M.gguf` (`2892 MiB`, SHA-256 `217002fa8008ef4fc6d548353a3aebef055a96e6ff8e0e2c0953ef8254a89c14`)
  - `models/mmproj-Qwen3.5-4B-Q8_0.gguf` (`350 MiB`, SHA-256 `5a5ba634d46f9888599963bfc52194eadf099e1efdbee46d71957d911cf62654`)
  - `models/templates/qwen35_audited.jinja` (`7756 bytes`, SHA-256 `a4aee8afcf2e0711942cf848899be66016f8d14a889ff9ede07bca099c28f715`)
- **VRAM peak (`<= 5.2 GB` / `<= 5324 MiB` budget):**
  - Baseline before `llama-server`: `455 MiB` (Windows host desktop overhead on 8192 MiB RTX 3060 Ti).
  - `-c 4096` (`image-max-tokens = 768`, `cache-type-k/v = q8_0`, `flash-attn = on`): `4137 MiB` total (`4.04 GiB`, delta `+3682 MiB`, `1187 MiB` headroom below budget); throughput `~478-492 tok/s` prompt eval, `~104 tok/s` generation.
  - `-c 8192` (`image-max-tokens = 1024`, `cache-type-k/v = q8_0`, `flash-attn = on`): `4253 MiB` total (`4.15 GiB`, delta `+3798 MiB`, `+116 MiB` over `-c 4096`, `1071 MiB` headroom below budget).
- **Exact `POST /slots/0?action=erase` Router Mode contract & SSM / Gated DeltaNet canary bleed:**
  - Exact HTTP contract: `erase_ok_mode = "body_model"` (`POST /slots/0?action=erase` with JSON body `{"model": "qwen3.5-4b"}` -> HTTP `200`, `{"id_slot":0,"n_erased":51}` / `52`). Both `?model=...` query string and empty body return HTTP `400`.
  - **Critical runtime requirement discovered:** `llama-server` (`tools/server/server-context.cpp:6347`) returns HTTP `501` for all `/slots/{id}?action=*` calls unless `--slot-save-path <dir>` is set. Passing a `0500` read-only empty directory on `tmpfs` satisfies `fs_is_directory` so `action=erase` returns HTTP `200` (calling `slot->prompt_clear()` -> `mem.seq_rm(id, -1, -1)` which clears attention KV + `llama_memory_recurrent` SSM states) while `action=save` fails closed (`HTTP 500`, 0 bytes written to disk).
  - **Canary bleed result:** `canary_leaked = false` (`cached_tokens = 0`, `cache_n = 0`, model replied `"NONE"`). Fallback `[gemma4-e4b-alt]` **NOT required**.
  - **Operational security note for `nuka-adapters-ai` / `bwrap`:** `llama-server` Router Mode spawns its child model instance on an ephemeral localhost port without inheriting `--api-key-file`; keep the `llama-server` process isolated inside its dedicated loopback/network namespace in production.
- **Thinking toggle (`reasoning-format = deepseek`, `reasoning-budget = 1024`):**
  - `enable_thinking: false` -> HTTP `200`, `content = "42"`, `reasoning_content_len = 0`, `completion_tokens = 3`.
  - `enable_thinking: true` -> HTTP `200`, `content = "42"`, `reasoning_content_len = 531`, `completion_tokens = 192`, `saw_think_tag_raw = false`, `think_tag_after_strip = false` (zero VRAM swaps; Barrier 1 still enforces defensive `<think>` stripping).
- **Jinja template manual audit:** Inspected all 154 lines of `models/templates/qwen35_audited.jinja`; clean ChatML + vision/video + XML tool-call template enforcing `system` at index 0, forbidding images/videos in `system`, rejecting unknown roles, and toggling `<think>` cleanly on `enable_thinking` (0 URLs, 0 hidden instructions, 0 bidi/control chars). Expanded GGUF header scan window in `scripts/spike_day1_llm.sh` from `8 MiB` to `32 MiB` to accommodate Qwen3.5's 248k-token vocabulary header.

## 3. `docling-slim` Zero-PyTorch & Native-Lib Check (`FALLBACK_ACTIVATED`)

- `docling-slim` resolves on `CPython 3.14.4` with `0 torch`.
- **Blocking transitive issues found:**
  - `feat-ocr-rapidocr-onnx` (`rapidocr==3.10.1`) pulls `opencv-python-headless==5.1.0.95` bundling banned FFmpeg libs (`libavcodec`, `libavformat`, `libavutil`, `libswscale`, `libswresample`).
  - `docling-slim[convert-core,format-pdf]` pulls `scipy==1.18.1` bundling `LGPL-2.1-or-later` `libquadmath*.so`.
  - `docling-parse` pulls `pillow==13.0.0` (`CVE-2026-137940`, unpatched).
- **Mitigation activated:** Formal clean fallback base configured in `workers/doc_ingest_worker_py/pyproject.toml`: `pypdfium2`, `onnxruntime`, `charset-normalizer`, `numpy`, `pyclipper`, `pydantic`, `shapely` -> **0 CVEs, 0 LGPL, 0 FFmpeg, 0 torch**.
- **Bonus probe (`sherpa-onnx==2.0.4`):** Clean `Apache-2.0` `cp314` wheel, but `.so` contains `'espeak'` strings -> deferred to F2 pending symbol/license audit.

## 4. Initial `models.lock.json` (`PASS_SPIKE_PINNED`)

- 28 artifact entries validated by `scripts/verify_models_lock.py --allow-pending` and `verify_models_lock_and_venvs.py`.
- 8 artifacts pinned (`3` Day-1 Spike artifacts: `qwen3.5-4b-q4km`, `qwen3.5-4b-mmproj-q80`, `jinja-qwen35-audited` with verified SHA-256 digests and GGUF/UTF-8 magic checks, plus `5` `prompts/*.txt` templates; `runtimes.llama_cpp.version_or_commit = "1.2.0-dev+26d4e03"`).
- Remaining 20 later-phase artifacts (`F1B`-`F4.0` and unused fallback presets) remain `pending_download`.

## 5. WSL2 `Ubuntu 26.04.1 LTS` Sandbox & Toolchain (`PASS`)

- `bwrap 0.11.1` (`--unshare-net --cap-drop ALL`): **PASS**.
- `unshare -r -n true` (0 Admin): **PASS**.
- `cgroup2fs` unified v2 active: **PASS**.
- `systemd` PID 1 running: **PASS**.
- `ulimit -l = 65536` (`64 MiB` = `LimitMEMLOCK=64M`): **PASS**.
- AppArmor: disabled in WSL2 kernel (`N`); `/etc/apparmor.d/bwrap-userns-restrict` override required on native Ubuntu 26.04 LTS hosts.
- `user-1000.slice`: `Delegate=no` (unit drop-in documented in `scripts/setup_wsl2_dev.sh`).
