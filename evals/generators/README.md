# Nuka Synthetic Eval Generators (`evals/generators/`)

Isolated **dev-only** tooling following `docs/guides/google_ai_pro_workflow.md` Playbook B.
Strictly excluded from `evals/.venv`, `workers/`, CI runtime dependencies, production code (`core/`, `packs/`), and the commercial SBOM (`NOTICE`).

## Safety Rules

- **Zero real PII, secrets, or `All Rights Reserved` assets** (`assets/branding_v3/`, `design/`).
- Read `GEMINI_API_KEY` exclusively from process environment (never write keys to files or Git).
- Use RFC 2606 domains (`example.com`, `example.org`, `example.net`, `example.es`) for any synthetic email addresses.
- Always run the deterministic 0-network validator before committing any `.jsonl` under `evals/datasets/`.

## Playbook B Usage

1. **Prompt iteration (0 USD, manual):** Use Google AI Studio Playground (web) to tune `prompts/*.txt` templates on synthetic inputs only, then update SHA-256 hashes in `models.lock.json` and run `python3 scripts/verify_models_lock.py --only-format prompt`.
2. **Dry-run plan (0 network, 0 key required):**
   ```bash
   python3 -m evals.generators.generate_router_golden --dry-run
   ```
3. **Generate `router_golden_es_en.jsonl` (10 requests, `gemini-helium` + `thinking_level=high`, `~0.20-0.45 USD`, isolated venv):**
   ```bash
   export GEMINI_API_KEY="<from-password-manager>"
   python3 -m evals.generators.generate_router_golden --output evals/datasets/router_golden_es_en.jsonl
   ```
4. **Validate deterministically (0 network):**
   ```bash
   python3 -m evals.generators.validate_router_golden evals/datasets/router_golden_es_en.jsonl
   python3 -m unittest evals/generators/test_router_golden_validator.py
   ```
