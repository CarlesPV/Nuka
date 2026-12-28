#!/usr/bin/env python3
"""Audit Nuka repository hygiene: forbidden Unicode/emojis, secrets, emails, HTML CSP,
and unsafe artifacts."""

from __future__ import annotations

import argparse
import importlib.util
import os
import re
import sys
from pathlib import Path

FORBIDDEN_CHARS: dict[str, str] = {
    "\u2014": "U+2014 (em-dash)",
    "\u2013": "U+2013 (en-dash)",
    "\u2713": "U+2713 (check mark)",
}

# Common Unicode emoji / dingbat / pictograph ranges.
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

HYGIENE_DIRS = ("docs", "design", "assets", "client_flutter/lib")
LEGAL_ROOT_FILES = (
    "LICENSE",
    "COMMERCIAL_LICENSE.md",
    "NOTICE",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "AGENTS.md",
    "README.md",
)

TEXT_EXTS = {
    ".md", ".txt", ".json", ".toml", ".yaml", ".yml", ".rs", ".py", ".dart",
    ".js", ".ts", ".css", ".html", ".svg", ".sql", ".sh", ".ps1", ".ini", ".arb",
    ".ipynb",
}

FORBIDDEN_EXTENSIONS = {
    ".db", ".sqlite", ".sqlite3",
    ".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib",
    ".h5", ".hdf5", ".keras", ".dill", ".cloudpickle", ".mar",
}

FORBIDDEN_FILENAMES = {
    "vault_header.json",
    "tombstones_ledger.enc",
}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private-key-pem", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("paseto-v4-token", re.compile(r"\bv4\.(?:local|secret|public)\.[A-Za-z0-9_-]{32,}")),
    ("bearer-token", re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/=]{24,}")),
    ("x-nuka-test-token", re.compile(r"\bX-Nuka-Test-Token\s*[:=]\s*['\"]?(?!<|os\.environ|EXAMPLE|REDACTED|\$)[A-Za-z0-9_-]{20,}", re.IGNORECASE)),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("github-fine-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    ("openai-like-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("google-gemini-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("gemini-api-key-assign", re.compile(r"\bGEMINI_API_KEY\s*=\s*['\"]?(?!<|os\.environ|EXAMPLE|REDACTED|\$)[A-Za-z0-9_-]{20,}")),
]

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
SAFE_EMAIL_DOMAINS = {
    "example.com", "example.org", "example.net", "invalid", "localhost",
    "test.local", "nuka.local", "placeholder.example", "empresa.es",
}
SAFE_EMAIL_TLDS = (".example", ".invalid", ".test", ".localhost")

SKIP_DIRS = {
    ".git", "target", "node_modules", ".venv", "__pycache__", ".dart_tool",
    "build", "docs_oficiales", ".mypy_cache", ".ruff_cache", ".pytest_cache",
}


def should_skip_dir(name: str) -> bool:
    return name in SKIP_DIRS


def iter_repo_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in sorted(dirnames) if not should_skip_dir(d)]
        base = Path(dirpath)
        for fname in sorted(filenames):
            files.append(base / fname)
    return files


def is_hygiene_target(rel_posix: str) -> bool:
    if rel_posix in LEGAL_ROOT_FILES:
        return True
    return any(rel_posix.startswith(prefix + "/") for prefix in HYGIENE_DIRS)


def read_text_safely(path: Path) -> str | None:
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def is_self_file(path: Path, self_path: Path) -> bool:
    try:
        return path.resolve() == self_path.resolve()
    except OSError:
        return False


def _load_csp_checker(root: Path):
    hygiene_py = root / "scripts" / "check_hygiene.py"
    if not hygiene_py.is_file():
        hygiene_py = Path(__file__).resolve().parents[4] / "scripts" / "check_hygiene.py"
    if not hygiene_py.is_file():
        return None
    spec = importlib.util.spec_from_file_location("nuka_check_hygiene", hygiene_py)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return getattr(mod, "check_html_csp", None)


def audit_repo(root: Path, check_emails: bool = True) -> list[str]:
    findings: list[str] = []
    self_path = Path(__file__)
    csp_checker = _load_csp_checker(root)

    for path in iter_repo_files(root):
        rel = path.relative_to(root).as_posix()
        name_lower = path.name.lower()
        ext_lower = path.suffix.lower()

        # 1. Forbidden filenames
        if name_lower in FORBIDDEN_FILENAMES:
            findings.append(f"[ARTIFACT] Forbidden filename present: {rel}")

        # 2. Forbidden binary/unsafe extensions (skip .pth only if small plain-text site-packages marker)
        if ext_lower in FORBIDDEN_EXTENSIONS:
            if ext_lower == ".pth":
                txt = read_text_safely(path)
                if txt is not None and len(txt) < 16384 and "import " not in txt:
                    continue
            findings.append(f"[ARTIFACT] Forbidden extension ({ext_lower}): {rel}")
            continue

        # Only scan text files for content rules
        if ext_lower not in TEXT_EXTS and rel not in LEGAL_ROOT_FILES:
            continue

        # Avoid flagging literal regex definitions inside this script itself
        if is_self_file(path, self_path):
            continue

        content = read_text_safely(path)
        if content is None:
            continue

        # 3. Forbidden Unicode and emojis on hygiene-scoped paths (report every occurrence)
        if is_hygiene_target(rel):
            for ch, label in FORBIDDEN_CHARS.items():
                for m_ch in re.finditer(re.escape(ch), content):
                    line_no = content.count("\n", 0, m_ch.start()) + 1
                    findings.append(f"[UNICODE] {label} in {rel}:{line_no}")
            for m_emoji in EMOJI_RE.finditer(content):
                ch = m_emoji.group(0)
                if ch not in FORBIDDEN_CHARS:
                    line_no = content.count("\n", 0, m_emoji.start()) + 1
                    findings.append(f"[EMOJI] U+{ord(ch):04X} in {rel}:{line_no}")

        # 4. Secrets scan across all text files (check every occurrence individually)
        in_test_path = "tests/" in rel or rel.startswith("tests/")
        for label, pat in SECRET_PATTERNS:
            for m in pat.finditer(content):
                matched = m.group(0)
                if "EXAMPLE" in matched or "REDACTED" in matched or "..." in matched:
                    continue
                if in_test_path and any(tok in matched.lower() for tok in ("invalid", "dummy", "fake")):
                    continue
                line_no = content.count("\n", 0, m.start()) + 1
                findings.append(f"[SECRET] Potential {label} in {rel}:{line_no}")

        # 5. Personal email leak check (exclude example/documentation placeholder domains)
        if check_emails:
            for m in EMAIL_RE.finditer(content):
                domain = m.group(1).lower()
                if domain in SAFE_EMAIL_DOMAINS or domain.endswith(SAFE_EMAIL_TLDS):
                    continue
                if domain in {"users.noreply.github.com", "github.com", "polyformproject.org"}:
                    continue
                line_no = content[: m.start()].count("\n") + 1
                findings.append(f"[EMAIL] Non-placeholder email domain '{domain}' in {rel}:{line_no}")

    # 6. HTML CSP check on design/*.html and assets/branding_v3/nuka_mascot_demo.html (shared logic)
    if csp_checker is not None:
        html_targets: list[Path] = []
        design_dir = root / "design"
        if design_dir.is_dir():
            html_targets.extend(sorted(design_dir.glob("*.html")))
        mascot_demo = root / "assets" / "branding_v3" / "nuka_mascot_demo.html"
        if mascot_demo.is_file():
            html_targets.append(mascot_demo)
        for hpath in html_targets:
            for err in csp_checker(hpath, hpath.relative_to(root)):
                findings.append(f"[CSP] {err}")

    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit Nuka repository hygiene (Unicode/emojis, secrets, emails, CSP, unsafe artifacts)."
    )
    parser.add_argument(
        "--root",
        "--repo-root",
        dest="root",
        type=Path,
        default=Path.cwd(),
        help="Repository root path (default: current working directory).",
    )
    parser.add_argument(
        "--no-email-check",
        action="store_true",
        help="Skip non-placeholder email domain scan.",
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    if not root.is_dir():
        print(f"ERROR: Root directory does not exist: {root}", file=sys.stderr)
        return 2

    findings = audit_repo(root, check_emails=not args.no_email_check)
    if findings:
        print(f"HYGIENE AUDIT FAILED ({len(findings)} finding(s)):")
        for item in findings:
            print(f"  - {item}")
        return 1

    print(f"HYGIENE AUDIT PASSED: {root} (0 forbidden chars, 0 secrets, 0 CSP issues, 0 unsafe artifacts).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
