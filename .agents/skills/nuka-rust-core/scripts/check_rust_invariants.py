#!/usr/bin/env python3
"""Scan Nuka Rust crates for non-negotiable architectural/security invariants.

Checks core/, packs/, and bins/ for:
  - Direct wall-clock calls outside SystemClock (Utc::now, Local::now,
    Timestamp::now, Zoned::now, SystemTime::now, Instant::now)
  - unsafe blocks/fns (strict in nuka-domain, nuka-ports, nuka-application)
  - Banned aws-lc-sys / aws-lc-fips-sys / aws-lc-rs references
  - ort / ort-sys outside bins/nuka-tts-worker

Exits 0 cleanly with an informational message if the Rust workspace is pre-code.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys
import tomllib
from typing import List, Pattern, Tuple

SCAN_DIRS = ("core", "packs", "bins")
PURE_CORE_CRATES = ("nuka-domain", "nuka-ports", "nuka-application")
BANNED_CARGO_DEPS = ("aws-lc-sys", "aws-lc-fips-sys", "aws-lc-rs", "pasetors", "orion", "chrono")

WALL_CLOCK_RE: Pattern[str] = re.compile(
    r"\b(?:chrono::)?(?:Utc|Local)::now\s*\(|\b(?:jiff::)?(?:Timestamp|Zoned)::now\s*\(|\b(?:std::time::)?(?:SystemTime|Instant)::now\s*\("
)
AWS_LC_RE: Pattern[str] = re.compile(r"\baws[-_]lc[-_](?:sys|fips[-_]sys|rs)\b")
ORT_DEP_RE: Pattern[str] = re.compile(r'^\s*(?:ort|ort-sys)\s*[=.]', re.MULTILINE)
ORT_USE_RE: Pattern[str] = re.compile(r"\b(?:use\s+ort\b|ort::)")
UNSAFE_CODE_RE: Pattern[str] = re.compile(r"\bunsafe\s+(?:fn|impl|trait|extern|mod|\{)")
FORBID_UNSAFE_RE: Pattern[str] = re.compile(r"#!\s*\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]")
DENY_OR_FORBID_UNSAFE_RE: Pattern[str] = re.compile(r"#!\s*\[\s*(?:forbid|deny)\s*\(\s*unsafe_code\s*\)\s*\]")
ALLOW_UNSAFE_RE: Pattern[str] = re.compile(r"#!?\s*\[\s*allow\s*\([^)]*\bunsafe_code\b[^)]*\)\s*\]")
ALLOW_DISALLOWED_METHODS_RE: Pattern[str] = re.compile(
    r"#!?\s*\[\s*allow\s*\([^)]*\bclippy::disallowed_methods\b[^)]*\)\s*\]"
)


def _try_consume_rust_raw_string(text: str, i: int) -> int | None:
    n = len(text)
    j = i
    if text[j : j + 2] in ("br", "cr"):
        j += 2
    elif text[j] == "r":
        j += 1
    else:
        return None
    hashes = 0
    while j < n and text[j] == "#":
        hashes += 1
        j += 1
    if j >= n or text[j] != '"':
        return None
    j += 1
    close = '"' + ("#" * hashes)
    end = text.find(close, j)
    return n if end == -1 else end + len(close)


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


def strip_rust_comments(text: str) -> str:
    """Strip Rust // and nested /* */ comments while preserving string/raw-string/char literals and newlines."""
    out: list[str] = []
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
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        # Raw strings (preserve contents!)
        raw_end = _try_consume_rust_raw_string(text, i)
        if raw_end is not None and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            out.append(text[i:raw_end])
            i = raw_end
            continue
        # Normal / byte / c-string (preserve contents!)
        if ch == '"' or (ch in ("b", "c") and i + 1 < n and text[i + 1] == '"' and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"))):
            if ch != '"':
                out.append(ch)
                i += 1
            out.append('"')
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    out.append(text[i : i + 2])
                    i += 2
                    continue
                out.append(text[i])
                i += 1
                if text[i - 1] == '"':
                    break
            continue
        # Char literal (distinguish from lifetimes)
        char_end = _try_consume_rust_char(text, i)
        if char_end is not None:
            out.append(text[i:char_end])
            i = char_end
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_toml_comments(text: str) -> str:
    """Strip TOML # comments while preserving quoted strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_quote: str | None = None
    while i < n:
        ch = text[i]
        if in_quote is not None:
            if in_quote in ('"', '"""') and ch == "\\" and i + 1 < n:
                out.append(text[i : i + 2])
                i += 2
                continue
            if text.startswith(in_quote, i):
                out.append(in_quote)
                i += len(in_quote)
                in_quote = None
                continue
            out.append(ch)
            i += 1
        else:
            if text.startswith('"""', i):
                out.append('"""')
                i += 3
                in_quote = '"""'
            elif text.startswith("'''", i):
                out.append("'''")
                i += 3
                in_quote = "'''"
            elif ch in ('"', "'"):
                out.append(ch)
                i += 1
                in_quote = ch
            elif ch == "#":
                while i < n and text[i] != "\n":
                    i += 1
            else:
                out.append(ch)
                i += 1
    return "".join(out)


def has_preceding_clock_allow(lines: List[str], lineno: int) -> bool:
    """Return True if #[allow(...clippy::disallowed_methods...)] is on this line or immediately preceding attr lines."""
    idx = lineno - 1
    if ALLOW_DISALLOWED_METHODS_RE.search(lines[idx]):
        return True
    j = idx - 1
    while j >= 0:
        s = lines[j].strip()
        if not s:
            break
        if ALLOW_DISALLOWED_METHODS_RE.search(s):
            return True
        if s.startswith("#[") or s.startswith("#!["):
            j -= 1
            continue
        break
    return False


def _crate_cargo_restricts_unsafe(cargo_path: pathlib.Path, root: pathlib.Path, forbid_only: bool) -> bool:
    if not cargo_path.is_file():
        return False
    allowed_vals = ("forbid",) if forbid_only else ("forbid", "deny")
    try:
        data = tomllib.loads(cargo_path.read_text(encoding="utf-8", errors="ignore"))
    except tomllib.TOMLDecodeError:
        return False
    lints = data.get("lints")
    if not isinstance(lints, dict):
        return False
    rust_lints = lints.get("rust")
    if isinstance(rust_lints, dict) and rust_lints.get("unsafe_code") in allowed_vals:
        return True
    if lints.get("workspace") is True:
        ws_cargo = root / "Cargo.toml"
        if ws_cargo.is_file():
            try:
                ws_data = tomllib.loads(ws_cargo.read_text(encoding="utf-8", errors="ignore"))
                ws_rust = ws_data.get("workspace", {}).get("lints", {}).get("rust", {})
                if isinstance(ws_rust, dict) and ws_rust.get("unsafe_code") in allowed_vals:
                    return True
            except tomllib.TOMLDecodeError:
                pass
    return False


def _crate_cargo_forbids_unsafe(cargo_path: pathlib.Path, root: pathlib.Path) -> bool:
    return _crate_cargo_restricts_unsafe(cargo_path, root, forbid_only=True)


def is_system_clock_file(path: pathlib.Path) -> bool:
    return path.name.lower() == "system_clock.rs"


def is_audited_unsafe_boundary(path: pathlib.Path) -> bool:
    name = path.name.lower()
    if name == "ffi.rs" and "nuka-adapters-sqlcipher" in path.parts:
        return True
    if name == "redaction.rs" and "nuka-infra-common" in path.parts:
        return True
    return False


def is_integration_test_file(path: pathlib.Path) -> bool:
    return "tests" in path.parts


def is_in_crate(path: pathlib.Path, crate_name: str) -> bool:
    return crate_name in path.parts


def scan_workspace(root: pathlib.Path) -> Tuple[List[str], int]:
    violations: List[str] = []
    files_scanned = 0

    for rel_dir in SCAN_DIRS:
        base = root / rel_dir
        if not base.exists():
            continue

        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            if "target" in path.parts:
                continue

            rel = path.relative_to(root).as_posix()

            if path.name == "Cargo.toml":
                files_scanned += 1
                raw_text = path.read_text(encoding="utf-8", errors="ignore")
                stripped_toml = strip_toml_comments(raw_text)
                if AWS_LC_RE.search(stripped_toml):
                    violations.append(f"{rel}: banned aws-lc-* reference in Cargo.toml")
                if True:
                    try:
                        cargo_data = tomllib.loads(raw_text)
                        dep_names: list[str] = []
                        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                            tbl = cargo_data.get(section)
                            if isinstance(tbl, dict):
                                for k, v in tbl.items():
                                    dep_names.append(k)
                                    if isinstance(v, dict) and isinstance(v.get("package"), str):
                                        dep_names.append(v["package"])
                        targets = cargo_data.get("target")
                        if isinstance(targets, dict):
                            for tval in targets.values():
                                if isinstance(tval, dict):
                                    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                                        tbl = tval.get(section)
                                        if isinstance(tbl, dict):
                                            for k, v in tbl.items():
                                                dep_names.append(k)
                                                if isinstance(v, dict) and isinstance(v.get("package"), str):
                                                    dep_names.append(v["package"])
                        for bad in BANNED_CARGO_DEPS:
                            if bad in dep_names:
                                violations.append(f"{rel}: banned crate '{bad}' in Cargo.toml")
                        if not is_in_crate(path, "nuka-tts-worker") and any(
                            d in ("ort", "ort-sys") for d in dep_names
                        ):
                            violations.append(f"{rel}: ort/ort-sys is allowed only in bins/nuka-tts-worker")
                    except tomllib.TOMLDecodeError:
                        if not is_in_crate(path, "nuka-tts-worker") and ORT_DEP_RE.search(stripped_toml):
                            violations.append(f"{rel}: ort/ort-sys is allowed only in bins/nuka-tts-worker")
                continue

            if path.suffix != ".rs":
                continue

            files_scanned += 1
            text = path.read_text(encoding="utf-8", errors="ignore")
            stripped_text = strip_rust_comments(text)
            in_pure_core = any(is_in_crate(path, c) for c in PURE_CORE_CRATES)
            in_tts = is_in_crate(path, "nuka-tts-worker")
            allow_clock = is_system_clock_file(path) or is_integration_test_file(path)

            if path.name in ("lib.rs", "main.rs") and path.parent.name == "src":
                crate_cargo = path.parent.parent / "Cargo.toml"
                if in_pure_core and path.name == "lib.rs":
                    if not FORBID_UNSAFE_RE.search(stripped_text) and not _crate_cargo_forbids_unsafe(crate_cargo, root):
                        violations.append(
                            f"{rel}: pure core crate must declare #![forbid(unsafe_code)] or [lints.rust] unsafe_code = \"forbid\""
                        )
                elif not in_pure_core and (
                    path.relative_to(root).parts[0] in ("packs", "bins")
                    or any(tok in path.name or tok in path.parent.parent.name for tok in ("adapters", "server", "infra-common"))
                ):
                    if not DENY_OR_FORBID_UNSAFE_RE.search(stripped_text) and not _crate_cargo_restricts_unsafe(
                        crate_cargo, root, forbid_only=False
                    ):
                        violations.append(
                            f"{rel}: crate must declare #![deny(unsafe_code)] or #![forbid(unsafe_code)]"
                        )

            stripped_lines = stripped_text.splitlines()
            for lineno, line in enumerate(stripped_lines, 1):
                if not line.strip():
                    continue

                if AWS_LC_RE.search(line):
                    violations.append(f"{rel}:{lineno}: banned aws-lc-* reference")

                if not in_tts and ORT_USE_RE.search(line):
                    violations.append(f"{rel}:{lineno}: ort usage outside nuka-tts-worker")

                if not allow_clock and ALLOW_DISALLOWED_METHODS_RE.search(line):
                    violations.append(
                        f"{rel}:{lineno}: #[allow(clippy::disallowed_methods)] permitted strictly in system_clock.rs"
                    )

                if not allow_clock and WALL_CLOCK_RE.search(line):
                    violations.append(
                        f"{rel}:{lineno}: direct wall-clock call outside system_clock.rs (use trait Clock)"
                    )

                if in_pure_core and UNSAFE_CODE_RE.search(line):
                    violations.append(
                        f"{rel}:{lineno}: unsafe code in pure core crate (#![forbid(unsafe_code)])"
                    )

                if in_pure_core and ALLOW_UNSAFE_RE.search(line):
                    violations.append(
                        f"{rel}:{lineno}: #[allow(unsafe_code)] forbidden in pure core crate"
                    )
                elif not in_pure_core and not is_audited_unsafe_boundary(path) and ALLOW_UNSAFE_RE.search(line):
                    violations.append(
                        f"{rel}:{lineno}: #[allow(unsafe_code)] permitted strictly in audited FFI/syscall boundaries (ffi.rs, redaction.rs)"
                    )

    return violations, files_scanned


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check Nuka Rust backend invariants across core/, packs/, and bins/."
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

    existing_dirs = [d for d in SCAN_DIRS if (root / d).exists()]
    if not existing_dirs:
        print(
            "INFO: Pre-code state (none of core/, packs/, bins/ exist yet). "
            "Rust invariant scanner ready."
        )
        return 0

    violations, count = scan_workspace(root)
    if violations:
        print(f"RUST INVARIANT VIOLATIONS ({len(violations)} found across {count} files):", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1

    print(f"OK: Scanned {count} Rust/Cargo files across {existing_dirs}; 0 invariant violations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
