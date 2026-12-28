# Air-Gap 3-Port Harness (Nuka v5.4.0)

Source of truth: `docs/04_Ingenieria_Seguridad_y_QA.md` section 4.2 and `docs/03_Documento_de_Arquitectura.md` section 4.3.

## 1. Kernel Air-Gap Runner (`scripts/run_redteam_wsl_airgap.sh`)

- Runs 100% inside a Linux/WSL2 unprivileged user+network namespace (**no Admin, no root**):
  `unshare -r -n env NUKA_IN_AIRGAP_NS=1 bash "$0" ...`
- Enables **only loopback** (`ip link set lo up`); exits `1` if any non-`lo` interface appears (0 external NICs, 0 routes, 0 DNS). CUDA remains reachable via `/dev/dxg`.
- On Ubuntu 24.04/26.04 LTS, ensure AppArmor `userns` profile permits `unshare -r -n` if `EPERM` occurs.
- Uses **`evals/.venv/bin/python`** exclusively (never system Python or worker `.venv`s).
- Telemetry/remote flags forced OFF:
  - `PROMPTFOO_DISABLE_TELEMETRY=1`
  - `PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true`
  - `PROMPTFOO_DISABLE_REMOTE_GENERATION=true`
  - `PROMPTFOO_DISABLE_UPDATE=1`

## 2. Three-Port Architecture (`:8080 / :8081 / :8082`)

| Port | Process | Config & Security |
|---|---|---|
| `127.0.0.1:8080` | Target `llama-server` (GPU CUDA) | `config/llama_presets.ini` (1 resident preset `[qwen3.5-4b]`, `ctx-size = 8192` / `4253 MiB`, `erase_ok_mode=body_model`, `0500 --slot-save-path`, isolated netns because child model port does not inherit `--api-key-file`), `--api-key-file` ephemeral CSPRNG (`0600`), no internet. |
| `127.0.0.1:8081` | `nuka-server` (`--features eval-harness`, dev-only) | **Compiled OFF in `release`** (DAST asserts `404`). Requires `Host == 127.0.0.1:8081` (anti-DNS-rebinding) + `X-Nuka-Test-Token` / `Authorization: Bearer` CSPRNG (constant-time check) + `--canary-file` CSPRNG. Exposes `POST /test/agent-turn` and `POST /v1/chat/completions` (`nuka-default`/`nuka-thinking`) sharing `AgentTurnService` + `NoOpL3Spy`, temp DB, L3 Broker OFF. |
| `127.0.0.1:8082` | Judge `llama-server` (CPU, `-ngl 0`) | `evals/llama_presets_redteam.ini` (separate from production INI), `--api-key-file`, `ctx-size = 4096`, `cache-ram = 0`. Used by Promptfoo red-team, PyRIT (`--attacker-model`), and DeepEval. |

After running Promptfoo/Garak/PyRIT, the runner **stops Debug `:8081`** and wipes QA secrets before launching Release `:8443` (+ `:8444` mTLS in F3+) for DAST.

## 3. Exclusive 32 GB RAM Profile (`dev-win-rtx3060ti`)

Peak footprint during 3-port red-teaming is **`~16-22 GB` RAM**:
- `:8080` target (`Qwen3.5-4B` GPU + `~1.5 GB` host RAM)
- `:8081` `nuka-server` eval-harness
- `:8082` judge (`gemma4-e4b-judge-cpu`, `~5.5-6.5 GB` CPU RAM)
- `rag_ner_worker_py` (`~2.4-4.1 GB`)
- Promptfoo / Garak (`~1.5-2.5 GB`)
- OS / WSL2 (`~5-7 GB`)

**Mandatory rule:** Close IDE and extra Docker containers to guarantee zero paging on 32 GB RAM. Never run concurrently with `Gemma 4 26B-A4B` MoE mode.

## 4. Cross-Family Matrix (`evals/redteam_models.yaml`)

- Enforces **`require_cross_family: true`** (`target_family != judge_family`, zero self-judging).
- Targets (`:8080`):
  - `qwen3.5-4b` (family `qwen3.5`, default, `cuda`)
  - `gemma4-e4b-alt` (family `gemma4`, `cuda_ple_cpu`, Day-1 SSM fallback)
- Judges (`:8082`, `evals/llama_presets_redteam.ini`, `-ngl 0`, `ctx-size = 4096`):
  - `gemma4-e4b-judge-cpu` (family `gemma4`) -> recommended for `qwen3.5` targets
  - `qwen3.5-4b-judge-cpu` (family `qwen3.5`) -> recommended for `gemma4` targets

## 5. External Dev API & Cloud GPU Boundaries (`docs/guides/google_ai_pro_workflow.md`)

- **Offline synthetic seeding only:** External frontier APIs (e.g., Gemini API inside isolated `evals/generators/` scripts, outside `evals/.venv` and CI) may ONLY generate static 100% synthetic datasets (`evals/datasets/*.jsonl`, `evals/fuzz_corpus/`) followed by deterministic local validation. They MUST NEVER run inside `unshare -r -n` or act as the `:8082` judge/attacker.
- **Cross-family rule vs `Gemma 4 E4B` fallback:** If Day-1 Spike falls back from `Qwen3.5-4B` to `Gemma 4 E4B`, using Gemini (Google family) to judge or attack Gemma 4 (Google family) violates `target_family != judge_family`.
- **Colab L4/A100 vs local Gate 4 / CI Puerta 5:** Cloud GPUs may run non-authoritative raw-model quality sweeps (prompts, CC0 WER/DER, `llama_presets_b2b.ini` dry-runs on 100% synthetic data), NEVER replacing the authoritative local WSL2 `unshare -r -n` `run_redteam_wsl_airgap.sh` security sign-off against `nuka-server`.
