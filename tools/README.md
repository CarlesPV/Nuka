# Nuka Dev Tooling Environment (`tools/`)

Isolated `uv` virtual environment (`tools/.venv`) for static analysis, formatting, CVE auditing, and license verification of Nuka Python runtime workers.

## Scope & SBOM Status

- **Excluded from commercial SBOM** (dev/CI tooling only).
- Strictly separated from `evals/.venv` (red-team/QA) and the 3 clean runtime environments under `workers/*/.venv`.
- Uses `pyproject.toml` + `uv.lock` with reproducible `uv sync --locked --no-dev`.

## Included Tools

- `ruff`: linting and formatting for `workers/` and tooling scripts.
- `mypy`: strict static type checking.
- `bandit`: Python SAST checks.
- `pip-audit`: CVE auditing against exported `uv.lock` requirements (`--strict`).
- `pip-licenses`: third-party license extraction for `scripts/verify_py_licenses.py`.
- `pytest`: test runner used across worker smoke tests when needed.

## Usage (Linux LTS / WSL2)

```bash
cd tools
uv sync --locked --no-dev
```
