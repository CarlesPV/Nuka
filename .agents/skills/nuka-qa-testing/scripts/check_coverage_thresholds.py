#!/usr/bin/env python3
"""Check Nuka v5.4.0 code coverage reports against mandatory thresholds."""

from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import re

HIGH_RUST_CRATES = ("nuka-domain", "nuka-application")
HIGH_RUST_THRESHOLD = 85.0
OTHER_RUST_THRESHOLD = 75.0
PYTHON_THRESHOLD = 80.0
FLUTTER_CORE_THRESHOLD = 80.0
CRATE_NAME_RE = re.compile(r"(?:^|/)(?:core|packs|bins)/([^/]+)/")


def _extract_crate_name(filename: str) -> str:
    norm = filename.replace("\\", "/")
    m = CRATE_NAME_RE.search(norm)
    if m:
        return m.group(1)
    for crate in HIGH_RUST_CRATES:
        if norm.startswith(f"{crate}/") or f"/{crate}/" in norm:
            return crate
    return "unknown"


def classify_rust_file(filename: str) -> str:
    norm = filename.replace("\\", "/")
    for crate in HIGH_RUST_CRATES:
        if f"/{crate}/" in norm or norm.startswith(f"core/{crate}/") or norm.startswith(f"{crate}/"):
            return "rust_core_high"
    return "rust_other"


def check_rust_llvm_cov_json(
    path: Path,
    allow_missing_bucket: bool = False,
    per_crate_min: float | None = None,
) -> tuple[bool, list[str]]:
    messages: list[str] = []
    data = json.loads(path.read_text(encoding="utf-8"))

    # Support cargo-llvm-cov export schema: { "data": [ { "files": [...], "totals": {...} } ] }
    datasets = data.get("data")
    if not isinstance(datasets, list) or not datasets:
        return False, [f"[RUST] Invalid llvm-cov JSON schema in {path} (missing non-empty 'data' list)."]

    high_covered = high_total = 0
    other_covered = other_total = 0
    per_crate: dict[str, list[int]] = {}

    for ds in datasets:
        for fentry in ds.get("files", []):
            fname = fentry.get("filename", "")
            lines = fentry.get("summary", {}).get("lines", {})
            cov = int(lines.get("covered", 0))
            cnt = int(lines.get("count", 0))
            if cnt == 0:
                continue
            bucket = classify_rust_file(fname)
            if bucket == "rust_core_high":
                high_covered += cov
                high_total += cnt
            else:
                other_covered += cov
                other_total += cnt
            cname = _extract_crate_name(fname)
            slot = per_crate.setdefault(cname, [0, 0])
            slot[0] += cov
            slot[1] += cnt

    ok = True
    if high_total > 0:
        pct = 100.0 * high_covered / high_total
        status = "PASS" if pct >= HIGH_RUST_THRESHOLD else "FAIL"
        messages.append(
            f"[RUST] {status}: nuka-domain/nuka-application = {pct:.2f}% "
            f"(required >= {HIGH_RUST_THRESHOLD:.1f}%, {high_covered}/{high_total} lines)"
        )
        if pct < HIGH_RUST_THRESHOLD:
            ok = False
    else:
        if allow_missing_bucket:
            messages.append("[RUST] SKIP: No lines reported for nuka-domain/nuka-application (--allow-missing-bucket).")
        else:
            messages.append("[RUST] FAIL: No lines reported for required bucket nuka-domain/nuka-application.")
            ok = False

    if other_total > 0:
        pct = 100.0 * other_covered / other_total
        status = "PASS" if pct >= OTHER_RUST_THRESHOLD else "FAIL"
        messages.append(
            f"[RUST] {status}: remaining Rust crates = {pct:.2f}% "
            f"(required >= {OTHER_RUST_THRESHOLD:.1f}%, {other_covered}/{other_total} lines)"
        )
        if pct < OTHER_RUST_THRESHOLD:
            ok = False
    else:
        if allow_missing_bucket:
            messages.append("[RUST] SKIP: No lines reported for remaining Rust crates (--allow-missing-bucket).")
        else:
            messages.append("[RUST] FAIL: No lines reported for required bucket remaining Rust crates.")
            ok = False

    if per_crate_min is not None:
        for cname in sorted(per_crate):
            ccov, ctot = per_crate[cname]
            if ctot == 0:
                continue
            cpct = 100.0 * ccov / ctot
            cstatus = "PASS" if cpct >= per_crate_min else "FAIL"
            messages.append(
                f"[RUST-CRATE] {cstatus}: {cname} = {cpct:.2f}% "
                f"(required >= {per_crate_min:.1f}%, {ccov}/{ctot} lines)"
            )
            if cpct < per_crate_min:
                ok = False

    return ok, messages


def check_python_coverage_xml(path: Path, allow_missing_bucket: bool = False) -> tuple[bool, list[str]]:
    tree = ET.parse(path)
    root = tree.getroot()

    line_rate = root.attrib.get("line-rate")
    if line_rate is not None:
        lines_valid = root.attrib.get("lines-valid")
        if lines_valid is not None and int(lines_valid) == 0:
            if allow_missing_bucket:
                return True, [f"[PYTHON] SKIP: Zero executable lines found in {path} (--allow-missing-bucket)."]
            return False, [f"[PYTHON] FAIL: Zero executable lines found in {path}."]
        pct = float(line_rate) * 100.0
        ok = pct >= PYTHON_THRESHOLD
        status = "PASS" if ok else "FAIL"
        return ok, [
            f"[PYTHON] {status}: line coverage = {pct:.2f}% (required >= {PYTHON_THRESHOLD:.1f}%)"
        ]

    covered = total = 0
    for line in root.iter("line"):
        total += 1
        if int(line.attrib.get("hits", "0")) > 0:
            covered += 1

    if total == 0:
        if allow_missing_bucket:
            return True, [f"[PYTHON] SKIP: Zero executable lines found in {path} (--allow-missing-bucket)."]
        return False, [f"[PYTHON] FAIL: Zero executable lines found in {path}."]

    pct = 100.0 * covered / total
    ok = pct >= PYTHON_THRESHOLD
    status = "PASS" if ok else "FAIL"
    return ok, [
        f"[PYTHON] {status}: line coverage = {pct:.2f}% "
        f"(required >= {PYTHON_THRESHOLD:.1f}%, {covered}/{total} lines)"
    ]


def check_flutter_lcov(path: Path, allow_missing_bucket: bool = False) -> tuple[bool, list[str]]:
    text = path.read_text(encoding="utf-8")
    current_file = ""
    covered = total = 0

    for raw_line in text.splitlines():
        if raw_line.startswith("SF:"):
            current_file = raw_line[3:].replace("\\", "/")
        elif raw_line.startswith("DA:") and "lib/core/" in current_file:
            parts = raw_line[3:].split(",")
            if len(parts) >= 2:
                total += 1
                if int(parts[1]) > 0:
                    covered += 1

    if total == 0:
        if allow_missing_bucket:
            return True, [f"[FLUTTER] SKIP: No lib/core/ lines reported in {path} (--allow-missing-bucket)."]
        return False, [f"[FLUTTER] FAIL: No lib/core/ lines reported in {path}."]

    pct = 100.0 * covered / total
    ok = pct >= FLUTTER_CORE_THRESHOLD
    status = "PASS" if ok else "FAIL"
    return ok, [
        f"[FLUTTER] {status}: lib/core/ coverage = {pct:.2f}% "
        f"(required >= {FLUTTER_CORE_THRESHOLD:.1f}%, {covered}/{total} lines)"
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify cargo-llvm-cov JSON, pytest coverage.xml, and Flutter lcov.info against Nuka thresholds."
    )
    parser.add_argument("--rust-json", type=Path, help="Path to cargo-llvm-cov JSON export.")
    parser.add_argument("--python-xml", type=Path, help="Path to pytest Cobertura coverage.xml.")
    parser.add_argument("--flutter-lcov", type=Path, help="Path to Flutter lcov.info.")
    parser.add_argument(
        "--per-crate-min",
        type=float,
        default=None,
        help="Optional minimum line coverage percentage enforced individually on each reported Rust crate.",
    )
    parser.add_argument(
        "--allow-missing-bucket",
        action="store_true",
        help="Allow 0 lines in a required coverage bucket (for partial path-scoped PR runs).",
    )
    parser.add_argument(
        "--root",
        "--repo-root",
        dest="root",
        type=Path,
        default=None,
        help="Optional repository root path.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print configured thresholds and exit 0 (pre-code / config check).",
    )
    args = parser.parse_args(argv)

    if args.dry_run or not (args.rust_json or args.python_xml or args.flutter_lcov):
        print("NUKA COVERAGE THRESHOLDS (dry-run / pre-code mode):")
        print(f"  - Rust nuka-domain / nuka-application : >= {HIGH_RUST_THRESHOLD:.1f}%")
        print(f"  - Rust remaining 13 crates            : >= {OTHER_RUST_THRESHOLD:.1f}%")
        print(f"  - Python workers (3 venvs)            : >= {PYTHON_THRESHOLD:.1f}%")
        print(f"  - Flutter client_flutter/lib/core/    : >= {FLUTTER_CORE_THRESHOLD:.1f}%")
        if not (args.rust_json or args.python_xml or args.flutter_lcov):
            print("No coverage files supplied; exiting 0 cleanly.")
            return 0
        print("Dry-run flag set; skipping threshold enforcement.")
        return 0

    all_ok = True
    messages: list[str] = []

    if args.rust_json:
        if not args.rust_json.is_file():
            messages.append(f"[RUST] FAIL: Report file not found: {args.rust_json}")
            all_ok = False
        else:
            ok, msgs = check_rust_llvm_cov_json(
                args.rust_json,
                args.allow_missing_bucket,
                per_crate_min=args.per_crate_min,
            )
            all_ok = all_ok and ok
            messages.extend(msgs)

    if args.python_xml:
        if not args.python_xml.is_file():
            messages.append(f"[PYTHON] FAIL: Report file not found: {args.python_xml}")
            all_ok = False
        else:
            ok, msgs = check_python_coverage_xml(args.python_xml, args.allow_missing_bucket)
            all_ok = all_ok and ok
            messages.extend(msgs)

    if args.flutter_lcov:
        if not args.flutter_lcov.is_file():
            messages.append(f"[FLUTTER] FAIL: Report file not found: {args.flutter_lcov}")
            all_ok = False
        else:
            ok, msgs = check_flutter_lcov(args.flutter_lcov, args.allow_missing_bucket)
            all_ok = all_ok and ok
            messages.extend(msgs)

    for m in messages:
        print(m)

    if all_ok:
        print("COVERAGE CHECK PASSED.")
        return 0
    print("COVERAGE CHECK FAILED.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
