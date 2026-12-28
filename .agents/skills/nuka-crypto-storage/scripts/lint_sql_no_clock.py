#!/usr/bin/env python3
"""Canonical SQL clock linter wrapper delegating to scripts/check_sql_clock_lint.py.

Nuka v5.4.0 requires deterministic UTC RFC 3339 timestamps injected from
`nuka_ports::Clock`. Delegates to the repository-level scripts/check_sql_clock_lint.py
when present to avoid logic drift.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


def _load_canonical_module() -> object:
    repo_script = Path(__file__).resolve().parents[4] / "scripts" / "check_sql_clock_lint.py"
    if not repo_script.is_file():
        raise FileNotFoundError(f"Canonical linter not found at {repo_script}")
    spec = importlib.util.spec_from_file_location("nuka_check_sql_clock_lint", repo_script)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load spec for {repo_script}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(argv: list[str] | None = None) -> int:
    mod = _load_canonical_module()
    return int(mod.main(argv))  # type: ignore[attr-defined]


if __name__ == "__main__":
    raise SystemExit(main())
