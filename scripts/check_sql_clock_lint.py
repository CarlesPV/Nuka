#!/usr/bin/env python3
"""Lint SQL migrations and Rust crate queries for forbidden SQL clock functions.

All timestamps in Nuka v5.4.0 MUST come deterministically from nuka_ports::Clock.
Rejects: CURRENT_TIMESTAMP, CURRENT_DATE, CURRENT_TIME, datetime(), date(),
         time(), julianday(), datetime('now', ...), date('now', ...),
         time('now', ...), strftime(..., 'now', ...), julianday('now', ...),
         and unixepoch(...).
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
    ("datetime()", re.compile(r"\bdatetime\s*\(\s*\)", re.IGNORECASE)),
    ("date()", re.compile(r"\bdate\s*\(\s*\)", re.IGNORECASE)),
    ("time()", re.compile(r"\btime\s*\(\s*\)", re.IGNORECASE)),
    ("julianday()", re.compile(r"\bjulianday\s*\(\s*\)", re.IGNORECASE)),
    ("datetime('now')", re.compile(r"\bdatetime\s*\(\s*['\"]now['\"]", re.IGNORECASE)),
    ("date('now')", re.compile(r"\bdate\s*\(\s*['\"]now['\"]", re.IGNORECASE)),
    ("time('now')", re.compile(r"\btime\s*\(\s*['\"]now['\"]", re.IGNORECASE)),
    ("strftime(...,'now')", re.compile(r"\bstrftime\s*\([^)]*['\"]now['\"]", re.IGNORECASE)),
    ("julianday('now')", re.compile(r"\bjulianday\s*\(\s*['\"]now['\"]", re.IGNORECASE)),
    ("unixepoch()", re.compile(r"\bunixepoch\s*\(", re.IGNORECASE)),
]

EXCLUDED_DIRS = {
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


def strip_sql_comments(text: str) -> str:
    """Strip SQL -- and /* */ comments across multiline text, preserving strings and newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'":
            out.append(ch)
            i += 1
            while i < n:
                out.append(text[i])
                if text[i] == "'":
                    if i + 1 < n and text[i + 1] == "'":
                        out.append("'")
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                out.append(text[i])
                if text[i] == '"':
                    if i + 1 < n and text[i + 1] == '"':
                        out.append('"')
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch == "-" and i + 1 < n and text[i + 1] == "-":
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _try_consume_rust_char(text: str, i: int) -> int | None:
    n = len(text)
    if text[i] != "'" or i + 2 >= n:
        return None
    if text[i + 1] == "\\":
        j = i + 2
        if j < n and text[j] == "x":
            j += 3
        elif j < n and text[j] == "u" and j + 1 < n and text[j + 1] == "{":
            brace = text.find("}", j + 2)
            if brace == -1:
                return None
            j = brace + 1
        else:
            j += 1
        return j + 1 if j < n and text[j] == "'" else None
    if text[i + 1] not in ("'", "\n", "\r") and text[i + 2] == "'":
        return i + 3
    return None


def extract_rust_string_literals(text: str) -> list[tuple[int, str]]:
    """Skip Rust // and nested /* */ comments and return (content_start_offset, literal_content) tuples."""
    literals: list[tuple[int, str]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue
        if ch in ("r", "b", "c") and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            j = i
            if text[j : j + 2] in ("br", "cr"):
                j += 2
            elif text[j] == "r":
                j += 1
            else:
                j = -1
            if j != -1:
                hashes = 0
                while j < n and text[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and text[j] == '"':
                    content_start = j + 1
                    close = '"' + ("#" * hashes)
                    end = text.find(close, content_start)
                    if end == -1:
                        literals.append((content_start, text[content_start:]))
                        i = n
                    else:
                        literals.append((content_start, text[content_start:end]))
                        i = end + len(close)
                    continue
        if ch == '"' or (
            ch in ("b", "c")
            and i + 1 < n
            and text[i + 1] == '"'
            and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"))
        ):
            if ch != '"':
                i += 1
            content_start = i + 1
            i = content_start
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == '"':
                    literals.append((content_start, text[content_start:i]))
                    i += 1
                    break
                i += 1
            else:
                literals.append((content_start, text[content_start:]))
            continue
        char_end = _try_consume_rust_char(text, i)
        if char_end is not None:
            i = char_end
            continue
        i += 1
    return literals


def collect_target_files(root: Path) -> list[Path]:
    targets: set[Path] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        for fname in filenames:
            if fname.lower().endswith(".sql"):
                targets.add(Path(dirpath) / fname)

    for rel_dir in ("core", "packs", "bins"):
        base = root / rel_dir
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
            for fname in filenames:
                if fname.lower().endswith(".rs"):
                    targets.add(Path(dirpath) / fname)

    return sorted(targets)


def scan_file(path: Path, rel: Path) -> list[str]:
    errors: list[str] = []
    ext = path.suffix.lower()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [f"ERROR: cannot read {rel}: {exc}"]

    if ext == ".sql":
        cleaned = strip_sql_comments(text)
        for label, regex in FORBIDDEN_PATTERNS:
            for m in regex.finditer(cleaned):
                lineno = cleaned.count("\n", 0, m.start()) + 1
                errors.append(f"SQL_CLOCK_LINT: {rel}:{lineno} forbidden SQL clock call {label}")
    elif ext == ".rs":
        for start_off, content in extract_rust_string_literals(text):
            for label, regex in FORBIDDEN_PATTERNS:
                for m in regex.finditer(content):
                    lineno = text.count("\n", 0, start_off + m.start()) + 1
                    errors.append(f"SQL_CLOCK_LINT: {rel}:{lineno} forbidden SQL clock call {label}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", "--root", dest="repo_root", type=Path, default=Path("."))
    args = parser.parse_args(argv)
    root = args.repo_root.resolve()

    targets = collect_target_files(root)
    if not targets:
        print("INFO: no *.sql files or core/packs/bins Rust sources present yet (pre-code state).")
        print("PASS: SQL clock lint check completed.")
        return 0

    errors: list[str] = []
    for fpath in targets:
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
