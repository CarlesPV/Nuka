#!/usr/bin/env python3
"""Check docs/codebase/ synchronization with crates, workers, and Flutter features plus Unicode hygiene."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

FORBIDDEN_CHARS: dict[str, str] = {
    "\u2014": "U+2014 (em-dash)",
    "\u2013": "U+2013 (en-dash)",
    "\u2713": "U+2713 (check mark)",
}

EMOJI_RE = re.compile(
    "["
    "\U0001F000-\U0001FAFF"
    "\U00002600-\U000027BF"
    "\U00002300-\U000023FF"
    "\U00002B50-\U00002B55"
    "\U0000FE0F"
    "\U0000200D"
    "]"
)

CRATE_ROOTS = ("core", "packs", "bins")
MAX_CARD_LINES_WARN = 60

EXPECTED_REQ_IDS = (
    [f"RF-{i:02d}" for i in range(1, 28)]
    + [f"RNF-{i:02d}" for i in range(1, 19)]
    + [f"RLEG-{i:02d}" for i in range(1, 14)]
    + [f"RHW-{i:02d}" for i in range(1, 5)]
)


def check_traceability_ids(trace_path: Path) -> list[str]:
    if not trace_path.is_file():
        return []
    text = trace_path.read_text(encoding="utf-8", errors="replace")
    missing = [
        rid for rid in EXPECTED_REQ_IDS
        if not re.search(rf"\b{re.escape(rid)}\b", text)
    ]
    if missing:
        return [f"[TRACEABILITY] Missing {len(missing)} requirement ID(s) in TRACEABILITY.md: {missing}"]
    return []


def check_card_line_lengths(codebase_docs: Path) -> list[str]:
    warnings: list[str] = []
    for subdir in ("crates", "workers", "flutter"):
        base = codebase_docs / subdir
        if not base.is_dir():
            continue
        for md in sorted(base.glob("*.md")):
            line_count = len(md.read_text(encoding="utf-8", errors="replace").splitlines())
            if line_count > MAX_CARD_LINES_WARN:
                warnings.append(
                    f"[WARN] Card {subdir}/{md.name} has {line_count} lines (recommended <= {MAX_CARD_LINES_WARN})."
                )
    return warnings


def discover_crates(root: Path) -> list[str]:
    crates: list[str] = []
    for base_name in CRATE_ROOTS:
        base = root / base_name
        if not base.is_dir():
            continue
        for child in sorted(base.iterdir()):
            if child.is_dir() and (child / "Cargo.toml").is_file():
                crates.append(child.name)
    return crates


def discover_workers(root: Path) -> list[str]:
    base = root / "workers"
    if not base.is_dir():
        return []
    workers: list[str] = []
    for child in sorted(base.iterdir()):
        if child.is_dir() and not child.name.startswith(".") and not child.name.startswith("__"):
            workers.append(child.name)
    return workers


def discover_flutter_features(root: Path) -> list[str]:
    base = root / "client_flutter" / "lib" / "features"
    if not base.is_dir():
        return []
    features: list[str] = []
    for child in sorted(base.iterdir()):
        if child.is_dir() and not child.name.startswith("."):
            features.append(child.name)
    return features


def check_docs_unicode(codebase_docs: Path) -> list[str]:
    findings: list[str] = []
    for md in sorted(codebase_docs.rglob("*.md")):
        try:
            text = md.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        rel = md.as_posix()
        for ch, label in FORBIDDEN_CHARS.items():
            for m_ch in re.finditer(re.escape(ch), text):
                line_no = text.count("\n", 0, m_ch.start()) + 1
                findings.append(f"[UNICODE] {label} in {rel}:{line_no}")
        for m in EMOJI_RE.finditer(text):
            ch = m.group(0)
            if ch not in FORBIDDEN_CHARS:
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append(f"[EMOJI] U+{ord(ch):04X} in {rel}:{line_no}")
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify docs/codebase/ has module cards for all present crates, workers, and Flutter features."
    )
    parser.add_argument(
        "--root",
        "--repo-root",
        dest="root",
        type=Path,
        default=Path.cwd(),
        help="Repository root path (default: current working directory).",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    if not root.is_dir():
        print(f"ERROR: Root directory does not exist: {root}", file=sys.stderr)
        return 2

    crates = discover_crates(root)
    workers = discover_workers(root)
    features = discover_flutter_features(root)
    codebase_docs = root / "docs" / "codebase"

    if not crates and not workers and not features:
        print("CODE DOCS SYNC: Pre-code state detected (0 crates, 0 workers, 0 Flutter features).")
        if codebase_docs.is_dir():
            uni = check_docs_unicode(codebase_docs)
            if uni:
                for item in uni:
                    print(f"  - {item}")
                return 1
            print("docs/codebase/ exists and passed Unicode hygiene.")
        else:
            print("docs/codebase/ not initialized yet (expected pre-code); exiting 0 cleanly.")
        return 0

    errors: list[str] = []
    if not codebase_docs.is_dir():
        print("CODE DOCS SYNC FAILED: Source units exist but docs/codebase/ is missing.")
        return 1

    for req_file in ("INDEX.md", "INVARIANTS.md", "TRACEABILITY.md", "SPIKE_LOG.md", "CHANGE_LOG.md"):
        if not (codebase_docs / req_file).is_file():
            errors.append(f"[MISSING] docs/codebase/{req_file}")

    for crate in crates:
        card = codebase_docs / "crates" / f"{crate}.md"
        if not card.is_file():
            errors.append(f"[MISSING] Crate card: docs/codebase/crates/{crate}.md")

    for worker in workers:
        card = codebase_docs / "workers" / f"{worker}.md"
        if not card.is_file():
            errors.append(f"[MISSING] Worker card: docs/codebase/workers/{worker}.md")

    if features:
        core_card = codebase_docs / "flutter" / "core.md"
        if not core_card.is_file():
            errors.append("[MISSING] Flutter core card: docs/codebase/flutter/core.md")
    for feat in features:
        card = codebase_docs / "flutter" / f"{feat}.md"
        if not card.is_file():
            errors.append(f"[MISSING] Flutter feature card: docs/codebase/flutter/{feat}.md")

    errors.extend(check_traceability_ids(codebase_docs / "TRACEABILITY.md"))
    errors.extend(check_docs_unicode(codebase_docs))
    warnings = check_card_line_lengths(codebase_docs)

    for w in warnings:
        print(w)

    if errors:
        print(f"CODE DOCS SYNC FAILED ({len(errors)} issue(s)):")
        for err in errors:
            print(f"  - {err}")
        return 1

    print(
        f"CODE DOCS SYNC PASSED: {len(crates)} crate(s), {len(workers)} worker(s), "
        f"{len(features)} Flutter feature(s) synchronized; 62/62 req IDs checked; 0 forbidden characters."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
