#!/usr/bin/env python3
"""Lint SQL migrations and sqlcipher adapter code for forbidden SQL clock functions.

All timestamps in Nuka v5.4.0 MUST come deterministically from nuka_ports::Clock.
Rejects: CURRENT_TIMESTAMP, CURRENT_DATE, CURRENT_TIME, datetime('now', date('now',
         time('now', strftime(...,'now', julianday('now', and unixepoch(.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("CURRENT_TIMESTAMP", re.compile(r"\bCURRENT_TIMESTAMP\b", re.IGNORECASE)),
    ("CURRENT_DATE", re.compile(r"\bCURRENT_DATE\b", re.IGNORECASE)),
    ("CURRENT_TIME", re.compile(r"\bCURRENT_TIME\b", re.IGNORECASE)),
    ("datetime('now'", re.compile(r"\bdatetime\s*\(\s*['\"]now['\"]", re.IGNORECASE)),
    ("date('now'", re.compile(r"\bdate\s*\(\s*['\"]now['\"]", re.IGNORECASE)),
    ("time('now'", re.compile(r"\btime\s*\(\s*['\"]now['\"]", re.IGNORECASE)),
    ("strftime(...,'now'", re.compile(r"\bstrftime\s*\([^)]*['\"]now['\"]", re.IGNORECASE)),
    ("julianday('now'", re.compile(r"\bjulianday\s*\(\s*['\"]now['\"]", re.IGNORECASE)),
    ("unixepoch(", re.compile(r"\bunixepoch\s*\(", re.IGNORECASE)),
]

SCAN_EXTS = {".sql", ".rs"}


def _strip_line_comment(line: str, ext: str) -> str:
    if ext == ".sql":
        return line.split("--", 1)[0]
    if ext == ".rs":
        return line.split("//", 1)[0]
    return line


def scan_file(path: Path, rel: Path) -> list[str]:
    errors: list[str] = []
    ext = path.suffix.lower()
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return [f"ERROR: cannot read {rel}: {exc}"]

    for lineno, raw in enumerate(lines, start=1):
        code = _strip_line_comment(raw, ext)
        for label, regex in FORBIDDEN_PATTERNS:
            if regex.search(code):
                errors.append(f"SQL_CLOCK_LINT: {rel}:{lineno} forbidden SQL clock call {label}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    args = parser.parse_args()
    root = args.repo_root.resolve()

    targets: set[Path] = set()
    # All *.sql files anywhere outside excluded/virtualenv/cache directories.
    excluded_dirs = {
        ".git",
        ".venv",
        "target",
        "node_modules",
        ".agents",
        "docs",
        "docs_oficiales",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "__pycache__",
        "build",
    }
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in excluded_dirs]
        for fname in filenames:
            if fname.lower().endswith(".sql"):
                targets.add(Path(dirpath) / fname)

    # All .sql and .rs files under core/nuka-adapters-sqlcipher/**.
    adapter_dir = root / "core" / "nuka-adapters-sqlcipher"
    if adapter_dir.is_dir():
        for dirpath, dirnames, filenames in os.walk(adapter_dir):
            dirnames[:] = [d for d in dirnames if d not in excluded_dirs]
            for fname in filenames:
                fpath = Path(dirpath) / fname
                if fpath.suffix.lower() in SCAN_EXTS:
                    targets.add(fpath)

    if not targets:
        print("INFO: no *.sql files or core/nuka-adapters-sqlcipher sources present yet (pre-code state).")
        print("PASS: SQL clock lint check completed.")
        return 0

    errors: list[str] = []
    for fpath in sorted(targets):
        errors.extend(scan_file(fpath, fpath.relative_to(root)))

    if errors:
        for err in errors:
            sys.stderr.write(f"{err}\n")
        sys.stderr.write(f"FAIL: {len(errors)} forbidden SQL clock call(s) found.\n")
        return 1

    print(f"PASS: SQL clock lint clean across {len(targets)} file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
