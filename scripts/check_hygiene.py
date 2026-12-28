#!/usr/bin/env python3
"""Repository hygiene and HTML CSP checker for Nuka v5.4.0.

Checks:
  1. Zero U+2014 (em-dash), zero U+2013 (en-dash), zero U+2713 (check mark), and zero emojis
     across docs/, design/, assets/, and root legal/governance files.
  2. Zero inline <script> blocks and strict CSP `script-src 'self'` across design/*.html
     and assets/branding_v3/nuka_mascot_demo.html.
"""

from __future__ import annotations

import argparse
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

FORBIDDEN_CODEPOINTS = {
    0x2014: "U+2014 (em-dash)",
    0x2013: "U+2013 (en-dash)",
    0x2713: "U+2713 (check mark)",
}

# Comprehensive emoji / pictograph codepoint ranges.
EMOJI_RANGES = (
    (0x1F300, 0x1F5FF),
    (0x1F600, 0x1F64F),
    (0x1F680, 0x1F6FF),
    (0x1F700, 0x1F77F),
    (0x1F780, 0x1F7FF),
    (0x1F800, 0x1F8FF),
    (0x1F900, 0x1F9FF),
    (0x1FA00, 0x1FA6F),
    (0x1FA70, 0x1FAFF),
    (0x2600, 0x26FF),
    (0x2700, 0x27BF),
)

TEXT_EXTS = {".md", ".txt", ".html", ".htm", ".css", ".js", ".json", ".svg", ".yaml", ".yml", ".toml", ".ini", ".arb"}
ROOT_LEGAL_FILES = (
    "LICENSE",
    "NOTICE",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "COMMERCIAL_LICENSE.md",
    "README.md",
)

SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)
SRC_ATTR_RE = re.compile(r"\bsrc\s*=", re.IGNORECASE)


def _is_emoji(cp: int) -> bool:
    for lo, hi in EMOJI_RANGES:
        if lo <= cp <= hi:
            return True
    return False


def scan_text_file(path: Path, rel: Path) -> list[str]:
    errors: list[str] = []
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return errors
    except OSError as exc:
        return [f"ERROR: cannot read {rel}: {exc}"]

    for lineno, line in enumerate(text.splitlines(), start=1):
        for ch in line:
            cp = ord(ch)
            if cp in FORBIDDEN_CODEPOINTS:
                errors.append(f"HYGIENE: {rel}:{lineno} contains forbidden {FORBIDDEN_CODEPOINTS[cp]}")
                break
            if _is_emoji(cp):
                errors.append(f"HYGIENE: {rel}:{lineno} contains forbidden emoji/pictograph U+{cp:04X}")
                break
    return errors


class _CspMetaParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.csp_values: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "meta":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if attr_map.get("http-equiv", "").strip().lower() == "content-security-policy":
            self.csp_values.append(attr_map.get("content", ""))


def check_html_csp(path: Path, rel: Path) -> list[str]:
    errors: list[str] = []
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [f"ERROR: cannot read HTML {rel}: {exc}"]

    # Verify strict Content-Security-Policy meta tag containing script-src 'self' (no unsafe-inline).
    parser = _CspMetaParser()
    parser.feed(content)
    if not parser.csp_values:
        errors.append(f"CSP: {rel} missing <meta http-equiv='Content-Security-Policy'> tag")
    else:
        policy = parser.csp_values[0]
        m_src = re.search(r"script-src\s+([^;]+)", policy, re.IGNORECASE)
        if not m_src:
            errors.append(f"CSP: {rel} CSP missing script-src directive ({policy!r})")
        else:
            src_val = m_src.group(1).strip()
            if "'self'" not in src_val:
                errors.append(f"CSP: {rel} script-src must include 'self' (got {src_val!r})")
            if "'unsafe-inline'" in src_val.lower() or "'unsafe-eval'" in src_val.lower():
                errors.append(f"CSP: {rel} script-src forbids unsafe-inline/unsafe-eval (got {src_val!r})")

    # Verify zero inline <script> blocks.
    for idx, match in enumerate(SCRIPT_TAG_RE.finditer(content), start=1):
        attrs, body = match.group(1), match.group(2)
        if not SRC_ATTR_RE.search(attrs) or body.strip():
            errors.append(f"CSP: {rel} contains inline <script> block #{idx}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    args = parser.parse_args()
    root = args.repo_root.resolve()

    errors: list[str] = []
    scanned_text = 0
    scanned_html = 0

    for dname in ("docs", "design", "assets", "client_flutter/lib/l10n"):
        target_dir = root / dname
        if not target_dir.is_dir():
            continue
        for fpath in sorted(target_dir.rglob("*")):
            if not fpath.is_file():
                continue
            if fpath.suffix.lower() in TEXT_EXTS:
                scanned_text += 1
                errors.extend(scan_text_file(fpath, fpath.relative_to(root)))

    for fname in ROOT_LEGAL_FILES:
        fpath = root / fname
        if fpath.is_file():
            scanned_text += 1
            errors.extend(scan_text_file(fpath, fpath.relative_to(root)))

    html_targets: list[Path] = []
    design_dir = root / "design"
    if design_dir.is_dir():
        html_targets.extend(sorted(design_dir.glob("*.html")))
    mascot_demo = root / "assets" / "branding_v3" / "nuka_mascot_demo.html"
    if mascot_demo.is_file():
        html_targets.append(mascot_demo)

    for hpath in html_targets:
        scanned_html += 1
        errors.extend(check_html_csp(hpath, hpath.relative_to(root)))

    if errors:
        for err in errors:
            sys.stderr.write(f"{err}\n")
        sys.stderr.write(
            f"FAIL: {len(errors)} hygiene/CSP violation(s) "
            f"(scanned {scanned_text} text file(s), {scanned_html} HTML file(s)).\n"
        )
        return 1

    print(f"PASS: hygiene & CSP clean ({scanned_text} text file(s), {scanned_html} HTML file(s)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
