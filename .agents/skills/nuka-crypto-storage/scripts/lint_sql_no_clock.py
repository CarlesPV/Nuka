#!/usr/bin/env python3
"""Lint SQL migrations and Rust storage queries for forbidden SQL clock functions.

Nuka v5.4.0 requires deterministic UTC RFC 3339 timestamps injected from
`nuka_ports::Clock`. Forbidden SQL functions:
  CURRENT_TIMESTAMP, CURRENT_DATE, CURRENT_TIME,
  datetime('now', ...), date('now', ...), time('now', ...),
  strftime(..., 'now', ...), julianday('now', ...), unixepoch(...)

Handles pre-code state cleanly (exits 0 with an informational message).
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys
from typing import List, Pattern, Tuple

FORBIDDEN_PATTERNS: List[Tuple[str, Pattern[str]]] = [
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


def strip_sql_comments(text: str) -> str:
    """Strip SQL -- and /* */ comments across full multiline text, preserving strings and newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        # Single-quoted SQL string literal (with '' escape)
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
        # Double-quoted SQL identifier (with "" escape)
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
        # Line comment --
        if ch == "-" and i + 1 < n and text[i + 1] == "-":
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        # Block comment /* ... */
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


def extract_rust_string_literals(text: str) -> List[Tuple[int, str]]:
    """Skip Rust // and nested /* */ comments and return (content_start_offset, literal_content) tuples."""
    literals: List[Tuple[int, str]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        # Line comment
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        # Nested block comment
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
        # Raw string r#"..."# / br#"..."# / cr#"..."#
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
        # Normal / byte / c-string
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
        # Char literal (distinguish from lifetimes)
        char_end = _try_consume_rust_char(text, i)
        if char_end is not None:
            i = char_end
            continue
        i += 1
    return literals


def collect_target_files(root: pathlib.Path) -> List[pathlib.Path]:
    files: List[pathlib.Path] = []
    search_bases = [
        root / "core" / "nuka-adapters-sqlcipher",
        root / "migrations",
        root / "core",
        root / "packs",
        root / "bins",
    ]
    seen: set[pathlib.Path] = set()
    for base in search_bases:
        if not base.exists():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file() or "target" in path.parts:
                continue
            if path in seen:
                continue
            if path.suffix == ".sql":
                seen.add(path)
                files.append(path)
            elif path.suffix == ".rs" and "nuka-adapters-sqlcipher" in path.parts:
                seen.add(path)
                files.append(path)
    return files


def scan_files(root: pathlib.Path, files: List[pathlib.Path]) -> List[str]:
    findings: List[str] = []
    for path in files:
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8", errors="ignore")
        if path.suffix == ".sql":
            cleaned = strip_sql_comments(text)
            for label, regex in FORBIDDEN_PATTERNS:
                for m in regex.finditer(cleaned):
                    lineno = cleaned.count("\n", 0, m.start()) + 1
                    findings.append(f"{rel}:{lineno}: forbidden SQL clock function {label}")
        elif path.suffix == ".rs":
            for start_off, content in extract_rust_string_literals(text):
                for label, regex in FORBIDDEN_PATTERNS:
                    for m in regex.finditer(content):
                        lineno = text.count("\n", 0, start_off + m.start()) + 1
                        findings.append(f"{rel}:{lineno}: forbidden SQL clock function {label}")
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Block non-deterministic SQL clock functions in Nuka migrations and queries."
    )
    parser.add_argument(
        "--root",
        "--repo-root",
        dest="root",
        default=".",
        help="Repository root directory to scan (default: current directory).",
    )
    args = parser.parse_args()
    root = pathlib.Path(args.root).resolve()

    files = collect_target_files(root)
    if not files:
        print(
            "INFO: Pre-code state (no .sql files or core/nuka-adapters-sqlcipher/*.rs found). "
            "SQL clock linter ready."
        )
        return 0

    findings = scan_files(root, files)
    if findings:
        print(f"SQL CLOCK LINT FAILED ({len(findings)} violation(s)):", file=sys.stderr)
        for item in findings:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(f"OK: Scanned {len(files)} SQL/Rust storage file(s); 0 forbidden SQL clock calls.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
