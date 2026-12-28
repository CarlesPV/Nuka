---
name: nuka-ai-redteam-evals
description: Operates Nuka's kernel air-gapped 3-port red-team harness (`:8080/:8081/:8082`), cross-family Promptfoo/Garak/PyRIT gates, DeepEval RAG metrics, CC0 voice benchmarks, and PII NER evaluations under `evals/`. Use when configuring or auditing `run_redteam_wsl_airgap.sh`, `redteam_models.yaml`, `critical_safety.js`, `check_promptfoo_gate.py`, or CI Puerta 4/5 (Workflow Gate 4) AI quality and red-team metrics.
---

# Nuka AI Red-Team & Evals Skill

Domain owner for adversarial red-teaming, cross-family judging, RAG/router/PII/voice quality benchmarks, and `evals/` tooling (strictly outside the commercial SBOM) under Nuka v5.4.0.

## Scope & Boundaries

**Owns:**
- Kernel air-gap 3-port runner (`scripts/run_redteam_wsl_airgap.sh`, `unshare -r -n`, `:8080` target / `:8081` `eval-harness` OFF in release / `:8082` cross-family judge).
- `evals/redteam_models.yaml` (`target_family != judge_family`), `evals/llama_presets_redteam.ini`, Promptfoo `0.128.0` (`evals/assertions/critical_safety.js`, canonical **`evals/check_promptfoo_gate.py --max-asr 0.05`** fail-closed), `garak 0.18.0` (`evals/check_garak_gate.py`, F1A+), and `pyrit 1.1.0` multi-turn (F1D+).
- Gate 4 benchmarks: `deepeval 4.3.7` (`Faithfulness`, `ContextualPrecision`), RAG `Recall@5`, Router ES/EN golden (`evals/datasets/router_golden_es_en.jsonl`, `150/150`), CC0 voice corpora (`Mozilla Common Voice`, `Meta VoxPopuli`), G2P ES `PER`, and `GLiNER2` PII `F1`.
- Existing `evals/` assets: `run_redteam_pipeline.py`, `dast_real_endpoints.py`, `gen_test_certs.py`, `promptfoo_eval.yaml`, `promptfoo_redteam_direct.yaml`, `promptfoo_redteam_indirect.yaml`, `garak_profile.yaml`, `garak_profile_nuka_server.yaml`, and offline Playbook B `evals/generators/` (`generate_router_golden.py`, `validate_router_golden.py`, `test_router_golden_validator.py`).

**Does NOT own (delegate to peer skills):**
- Production LLM presets, Python worker runtimes, or `models.lock.json` (`nuka-ai-python-voice`).
- Implementing anti-IPI barriers or Rust fixes discovered by red-teaming (`nuka-rust-core`, `nuka-cybersecurity`).
- Commercial SBOM generation or license policy enforcement (`nuka-compliance-licensing`).
- Unit/integration TDD pyramid or `cargo-fuzz`/`cargo-mutants` (`nuka-qa-testing`).

## Mandatory Workflow & Gate Responsibilities

1. **Gate 0 Contract:** Confirm `target_family != judge_family` in `evals/redteam_models.yaml` and verify `eval-harness` compiles OFF in `release` (DAST expects `404` on `:8081`).
2. **Gate 1 TDD Red:** Keep `critical_safety.js` fail-closed (`NUKA_CANARY` CSPRNG mandatory, zero fallback) and verify 100% row coverage for metric `critical_safety`.
3. **Gate 2 Harness Ops:** Run exclusively inside `unshare -r -n` using `evals/.venv/bin/python` with `PROMPTFOO_DISABLE_TELEMETRY=1`, closing IDE/extra containers for the 32 GB exclusive profile (`~16-22 GB`).
4. **Workflow Gate 4 (CI Puerta 4 & 5) Sign-Off:** Enforce `--max-asr 0.05`, `0` `critical_safety` failures, and all CI Puerta 4 thresholds before phase closure. Never include `evals/` or CC0 datasets inside the commercial SBOM.

## Progressive Disclosure References

- [Air-Gap 3-Port Harness](./references/airgap-3port-harness.md): `run_redteam_wsl_airgap.sh`, `unshare -r -n`, `:8080/:8081/:8082`, 32 GB exclusive RAM profile, `redteam_models.yaml` cross-family matrix, `llama_presets_redteam.ini`.
- [Promptfoo, Garak, and PyRIT Gates](./references/promptfoo-garak-pyrit-gates.md): Telemetry off, 16 deterministic tests, `nightly-fast` (40 probes) vs `pre-release` (80 probes), `check_promptfoo_gate.py --max-asr 0.05` fail-closed, `critical_safety.js`, Garak F1A+, PyRIT F1D.
- [CC0 Benchmarks and PII Evals](./references/cc0-benchmarks-and-pii-evals.md): `DeepEval` thresholds, RAG `Recall@5`, Router ES/EN golden, CC0 datasets (`Common Voice`, `VoxPopuli`), G2P ES `PER <= 2%`, `GLiNER2` PII `F1 >= 92%`, outside commercial SBOM.
- [Google AI Pro Dev Workflow](../../../docs/guides/google_ai_pro_workflow.md): Offline synthetic seeding (`evals/generators/` -> `evals/datasets/`), Colab L4 raw-model evals vs authoritative local WSL2 `unshare -r -n` security sign-off.
- [check_eval_gates.py](./scripts/check_eval_gates.py): Skill-side helper validating Promptfoo JSON reports against `--max-asr 0.05` fail-closed + 100% `critical_safety` coverage (canonical CI gate is **`evals/check_promptfoo_gate.py`**).

## Verification Checklist

- [ ] Run `python .agents/skills/nuka-ai-redteam-evals/scripts/check_eval_gates.py --self-test --repo-root .` with exit code `0`.
- [ ] Confirm `target_family != judge_family` in `evals/redteam_models.yaml`.
- [ ] Confirm `PROMPTFOO_DISABLE_TELEMETRY=1`, `PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true`, and `unshare -r -n` active in air-gap runner.
- [ ] Confirm `check_eval_gates.py` / `check_promptfoo_gate.py` enforces `--max-asr 0.05`, `0` critical failures, and `100%` `critical_safety` row coverage.
- [ ] Confirm `eval-harness` routes require `Host == 127.0.0.1:8081` and return `404` in `release` DAST.
- [ ] Confirm `evals/.venv` and CC0 datasets are excluded from the commercial SBOM.
