# Models, Presets, and VRAM/RAM Budgets (Nuka v5.4.0)

Source of truth: `docs/03_Documento_de_Arquitectura.md` sections 3.1-3.2 and 4.3.

## 1. `llama-server` Router Mode Contract

`nuka-application` verifies SHA-256 digests in `models.lock.json` for all binaries, GGUF weights, projectors (`mmproj-Q8_0`), `prompts/` templates, audited Jinja templates, and tokenizer JSONs before loading weights.

Launch flags:
- `--models-preset <ini_path> --models-max 1 --api-key-file <acl_path>`
- Ephemeral CSPRNG key written to a protected file (`open_strict_0600` on Linux/WSL2; `icacls <path> /inheritance:r /grant:r "%USERNAME%:(R)"` on Windows 11 Vulkan), never `--api-key` in `argv`/`env`.
- Router Mode erase requirement (Day-1 Spike verified on `llama.cpp 1.2.0-dev+26d4e03`): pass a `0500` read-only empty directory via `--slot-save-path`, send JSON body `{"model": "qwen3.5-4b"}` (`erase_ok_mode=body_model`), and isolate `llama-server` in a dedicated netns/loopback because its child model instance binds an ephemeral localhost port without inheriting `--api-key-file`.
- Common INI directives: `cache-ram = 0`, `slots = true`, `jinja = true` (with audited `--chat-template-file` or verified GGUF Jinja SHA-256), `reasoning-format = deepseek`, `reasoning-budget = 1024`, `parallel = 1` (dev) / `-np 4` (B2B), `ctx-size = 8192` (verified `4253 MiB` `<= 5.2 GB` on RTX 3060 Ti; `-c 4096` floor `4137 MiB`), `flash-attn = on`, `cache-type-k = q8_0`, `cache-type-v = q8_0`.

## 2. Four Separate INI Preset Files

Do not merge incompatible profiles into one INI file.

| File | Presets | Purpose & Notes |
|---|---|---|
| `config/llama_presets.ini` | `[qwen3.5-4b]`, `[gemma4-e4b-alt]`, `[qwen3.5-2b-hub-cpu]` (alt: `[gemma4-e2b-hub-cpu]`) | Standard dev 8 GB & Hub. **1 single resident preset** `[qwen3.5-4b]` (`Q4_K_M` default + `mmproj-Q8_0`, `image-max-tokens = 768` at `-c 4096`, `1024` at `-c 8192`). Toggle thinking via API `chat_template_kwargs: { "enable_thinking": false \| true }` with zero VRAM swaps. `Q5_K_M` optional only if `<= 5.2 GB` VRAM with Flutter + browser. |
| `config/llama_presets_moe.ini` | `[gemma4-26b-a4b-moe]` | Exclusive 32 GB dev profile (`Gemma 4 26B-A4B`, `IQ4_XS` ~13.5 GB / `Q4_K_M` ~16.5 GB disk, `~18.5-22 GB` process / `~21.8-29.3 GB` total system, `-ot ".ffn_.*_exps.=CPU"`, `6-10 tok/s`). Requires closing IDE/WSL2/Docker and unloading heavy workers. Never concurrent with 3-port red-teaming. |
| `config/llama_presets_b2b.ini` | `[b2b-gpu-16g]`, `[b2b-gpu-24g-throughput]`, `[b2b-gpu-24g-moe]` | F4.0 B2B multi-slot on `prod-worker-gpu` (3-8 concurrent users). `b2b-gpu-16g`: `Qwen3.5-4B Q4_K_M` (or `Gemma 4 E4B`), `-np 4`, `ctx-size = 16384` (4096/slot), `~7.5-9.5 GB` VRAM. `b2b-gpu-24g-throughput`: `Qwen3.5-9B Q4_K_M`, `-np 4`, `16384` total, `~10-12 GB` VRAM. `b2b-gpu-24g-moe`: `Gemma 4 26B-A4B Q4`, `-np 2`, `16384` total (8192/slot), `~18-20 GB` VRAM. Mandatory `POST /slots/{i}?action=erase` fail-closed and `cache_prompt = false` inter-user. |
| `evals/llama_presets_redteam.ini` | `[gemma4-e4b-judge-cpu]`, `[qwen3.5-4b-judge-cpu]` | CI Puerta 5 (Workflow Gate 4) cross-family judges on `:8082` (`-ngl 0`, `ctx-size = 4096`, `cache-ram = 0`), enforcing `target_family != judge_family`. |

## 3. Day-1 Spike Gate Results (`PASS` - `llama.cpp 1.2.0-dev+26d4e03` CUDA)

1. Exact Router Mode erase contract: `erase_ok_mode = body_model` (`POST /slots/0?action=erase` with `{"model": "qwen3.5-4b"}` -> HTTP `200`; `?model=...` and empty body return `400`). Requires `0500 --slot-save-path` read-only empty dir on `tmpfs` (blocks `action=save` with HTTP `500`, 0 bytes written).
2. **SSM / *Gated DeltaNet* Canary Leak Probe:** `canary_leaked = false` (`cached_tokens = 0`, `cache_n = 0`). Fallback `[gemma4-e4b-alt]` (`Gemma 4 E4B IQ4_XS`) is **not required**.
3. **VRAM verified (`<= 5.2 GB`):** `4137 MiB` at `-c 4096` (`image-max-tokens = 768`) and **`4253 MiB` at `-c 8192` (`image-max-tokens = 1024`)**.
4. **`models.lock.json` pinned:** `28` entries / `8` pinned (3 Spike model/template artifacts + `5` `prompts/*.txt`).
5. Confirm `Gemma 4 26B-A4B` non-expert and shared/PLE tensors fit in `<= 5.5-6.2 GB` VRAM on RTX 3060 Ti before MoE usage.

## 4. Cascade Router, `<think>` Strip, and `ContextBudget`

- **Level 0 (`< 50 ms`, 0 GPU):** Deterministic grammar, shortcuts, exact `"Hola, Shiny"` / `"Hola Shiny"` easter egg (human input only post-Barrier 1), HA entities (F3).
- **Level 1 (same resident model, 0 swaps):** JSON Schema call with `chat_template_kwargs: { "enable_thinking": false }`, never conflicting CLI flags or inline `/no_think`. Accuracy `>= 95%` on `>= 150` ES/EN golden cases. Latency `p95`: `<= 150 ms` (`dev-win-rtx3060ti`), `<= 1200 ms` (`dev-laptop-8845hs`), `<= 3500 ms` (`prod-hub-linux` CPU).
- **Level 2 (`FAST_CHAT`, auto-escalation, `DEEP_REASONING`, `TOOL_AGENT`):**
  - If `FAST_CHAT` or tool-calling fails JSON schema validation or returns `confidence < 0.70` after 1 retry, auto-escalate locally to `DEEP_REASONING` (`enable_thinking: true`, `reasoning-budget = 1024`, 0 swaps).
  - **100% `<think>...</think>` Backend Strip:** Response parser MUST strip all `<think>...</think>` blocks before DB persistence or UI output. Tainted reasoning is never persisted to Layer 2 memory or reused across turns.
  - Tool loop: `max_tool_steps <= 6`, L0-L3 + monotonic `is_tainted` check per call.
  - **KV Isolation Fail-Closed:** `cache_prompt: true` only inside identical `(tenant_id, owner_user_id, is_tainted)`. On any change or *Fork Clean Context*, run `cache-ram = 0` + `POST /slots/{i}?action=erase` (verify HTTP 200) + `cache_prompt: false`.
- **Deterministic `ContextBudget`:**
  - `-c 4096` floor: `system+tools <= 650`, `RAG <= 1024` (`top_k <= 4 x 256`), `history <= 1100`, `query <= 384`, `output/reasoning <= 938`. VLM isolated: `tools = []`, `RAG = 0`, `image-max-tokens = 768`, `history <= 512`.
  - `-c 8192`: `system+tools <= 900`, `RAG <= 2048` (`top_k <= 8 x 256`), `history <= 2800`, `query <= 512`, `output/reasoning <= 1932`. VLM: `image-max-tokens = 1024`.
  - Deterministic compaction triggers at `> 75%` of active window when `is_tainted = 0` (frozen in `CONFIDENTIAL`/`TERCEROS`).
  - Layer 2 memory facts wrapped in `<verified_user_facts>...</verified_user_facts>` (injected only when `is_tainted = 0`).

## 5. Hardware Profiles & RAM/VRAM Budgets

| Profile | Spec & Runtime | Budgets & Rules |
|---|---|---|
| `dev-win-rtx3060ti` | Ryzen 7 5800X, 32 GB DDR4, RTX 3060 Ti (CUDA via WSL2 `/dev/dxg`), backend 100% WSL2 Ubuntu 26.04 LTS | GPU peak `~3.8-4.95 GB` (`Q4_K_M` `-c 4096` + `mmproj-Q8_0`). Normal RAM w/o IDE: `~11.5-19.3 GB`; lazy-load + exclusivity with IDE/Docker (`~6-12 GB`). Red-team 3-port: `~16-22 GB` (close IDE/containers). MoE: `~21.8-29.3 GB` system (close IDE & heavy workers). |
| `dev-laptop-8845hs` | Ryzen 7 8845HS, 32 GB unified DDR5, Radeon 780M Vulkan native Win11 `24H2+` via WSL2 `networkingMode=mirrored` (`127.0.0.1:8080`) | `ubatch-size = 512` anti-TDR, `~14-25 tok/s`. Aggressive lazy-load (max 1 heavy worker), keep peak `< 26 GB` with IDE open. MoE 26B and 3-port red-team not guaranteed/recommended. |
| `prod-hybrid` | `prod-hub-linux` (Ubuntu Server 26.04 LTS, Ryzen `>= 6C/12T` Zen 3+, `>= 32 GB RAM`, TPM 2.0) + `prod-worker-gpu` (Ubuntu Server 26.04 LTS, `nuka-gpu-gateway :8444` mTLS) | Hub: 0 `doc_ingest_worker_py`; `~7.5-13.7 GB` normal / `~9.7-15.9 GB` failover incl. `[qwen3.5-2b-hub-cpu]` (`-ngl 0`, `~2.2 GB` lazy; alt `Gemma 4 E2B Q4_K_M`). Idle TTL eviction: `5 min` TTS -> `10 min` GLiNER2 -> `15 min` reranker; `PRAGMA shrink_memory` at `10 min`; `HTTP 503 Retry-After: 30` if RAM `< 1.5 GB` (exempt: `/healthz`, `/readyz`, `revoke`, `resolve`, `reconcile`). Pending offline queue cap: `<= 2 GB` or `TTL <= 24 h`. Failover `< 3 s` warm / `< 6 s` cold after `<= 1.0 s` health timeout. |

`nuka-server` MUST stay `<= 192 MiB RSS` idle with `0 bytes ort`.

## 6. Optional Level 3 `tier:cloud_byo` (F2 *Should*, Default OFF)

- Default hard caps: `daily_spend_cap_eur = 0.00`, `daily_token_cap = 0` (`0.00 EUR/day` default).
- Default allowlist (100% EU sovereign ZDR): `scaleway_paris` (native ZDR) and `mistral_eu_zdr` (`api.eu.mistral.ai` only, signed `zdr_contract_attested = true`, blocks `preview` and global `api.mistral.ai`). `Azure OpenAI EU Data Zone` is `enterprise_custom_opt_in` only (B2B F4.0, CLOUD Act notice signed by `OWNER`).
- Rust + SQL hard barriers: exclusive `PERSONAL`/`INTERNAL`, `is_tainted = 0`, `risk_level = 'L3'`, `detected_language IN ('es','en')` (`pii_ner_verified = true`, `F1 >= 92%`; `'und'` or unverified fails closed), TTL `<= 15 min`, mandatory Rust scrubber + `GLiNER2` redaction, redacted prompt viewer in L3 card, hardware `ES256` DER *low-S* approval, executed only via `SafeHttpClient` (`public_strict`).
