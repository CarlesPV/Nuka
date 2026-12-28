#!/usr/bin/env python3
"""Antigravity PreToolUse guardrail for Nuka.

Enforces non-negotiable security, licensing, hygiene, and determinism boundaries
before write_file, edit_file, or run_command executes.
Input: camelCase JSON on stdin. Output: strict protojson on stdout.
"""
from __future__ import annotations

import json
import re
import sys
import tomllib
from pathlib import Path

FORBIDDEN_FILENAMES = {
    "vault_header.json",
    "tombstones_ledger.enc",
    "nuka_vault.db",
    "nuka_ephemeral.db",
}

FORBIDDEN_EXTENSIONS = {
    ".db",
    ".sqlite",
    ".sqlite3",
    ".pkl",
    ".pickle",
    ".pt",
    ".pth",
    ".ckpt",
    ".joblib",
    ".h5",
    ".hdf5",
    ".keras",
    ".dill",
    ".cloudpickle",
    ".mar",
    ".pem",
    ".key",
}

# (pattern, message, allow_in_test_fixture)
SECRET_PATTERNS = [
    (
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
        "Private key material detected",
        True,
    ),
    (
        re.compile(r"v4\.(?:local|secret)\.[A-Za-z0-9_-]{32,}"),
        "PASETO secret/local token material detected",
        False,
    ),
    (
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "Google/Gemini API key material detected",
        False,
    ),
    (
        re.compile(
            r"\bGEMINI_API_KEY\s*=\s*['\"]?(?!<|os\.environ|EXAMPLE|REDACTED|\$)[A-Za-z0-9_-]{20,}"
        ),
        "Hardcoded GEMINI_API_KEY assignment detected",
        False,
    ),
    (
        re.compile(
            r"\b[A-Za-z0-9._%+-]+@(?:gmail|hotmail|outlook|live|yahoo|icloud|protonmail)\.[A-Za-z]{2,}\b",
            re.IGNORECASE,
        ),
        "Personal email provider address must not be written into repository files",
        True,
    ),
]

BANNED_RUST_DEPS = re.compile(r"\b(aws-lc-sys|aws-lc-fips-sys|aws-lc-rs)\b")
BANNED_PY_DEPS_SET = {
    "torch",
    "torchvision",
    "torchaudio",
    "torchcodec",
    "chardet",
    "soundfile",
    "kokoro-onnx",
    "espeakng-loader",
    "espeak-ng",
    "phonemizer",
    "easyocr",
    "python-bidi",
    "pymupdf",
    "fitz",
    "openwakeword",
    "av",
    "opencv-python",
    "opencv-python-headless",
    "scipy",
}
BANNED_FLUTTER_DEPS_RE = re.compile(
    r"^\s*(flutter_rust_bridge|google_fonts|firebase_messaging)\s*:",
    re.MULTILINE,
)
DART_TEXT_SCALER_NO_SCALING_RE = re.compile(r"\bTextScaler\.noScaling\b")
DEP_SPEC_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
PARTIAL_DEP_SPEC_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(?:===|==|!=|~=|>=|<=|>|<|@|;).*)?$"
)
UV_LOCK_NAME_RE = re.compile(r'^\s*name\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)

FORBIDDEN_UNICODE = re.compile(r"[\u2014\u2013\u2713]")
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

RUST_DIRECT_CLOCK = re.compile(r"\b(?:(?:chrono::)?(?:Utc|Local)|(?:jiff::)?(?:Timestamp|Zoned)|(?:std::time::)?(?:SystemTime|Instant))::now\s*\(")
CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")

DANGEROUS_COMMANDS = [
    (re.compile(r"\bgit\s+push\s+.*(?:--force|-f)\b", re.IGNORECASE), "ask", "Force push requires explicit user confirmation."),
    (re.compile(r"\bgit\s+reset\s+--hard\b", re.IGNORECASE), "ask", "git reset --hard may discard uncommitted work."),
    (re.compile(r"\bcargo\s+publish\b|\bnpm\s+publish\b|\buv\s+publish\b", re.IGNORECASE), "deny", "Package publishing is prohibited in F0-F3 pre-commercial phase."),
]


def normalize_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def strip_toml_comments(text: str) -> str:
    """Remove TOML # comments while preserving quoted strings and newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_quote: str | None = None
    while i < n:
        ch = text[i]
        if in_quote is not None:
            if in_quote == '"' and ch == "\\" and i + 1 < n:
                out.append(text[i : i + 2])
                i += 2
                continue
            if in_quote == '"""' and ch == "\\" and i + 1 < n:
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


def _extract_pyproject_deps(data: dict) -> list[str]:
    deps: list[str] = []
    project = data.get("project")
    if isinstance(project, dict):
        proj_deps = project.get("dependencies")
        if isinstance(proj_deps, list):
            deps.extend(d for d in proj_deps if isinstance(d, str))
        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for group in opt_deps.values():
                if isinstance(group, list):
                    deps.extend(d for d in group if isinstance(d, str))
    # Support partial edit_file snippets omitting [project] table header
    for top_key in ("dependencies", "dev-dependencies"):
        top_deps = data.get(top_key)
        if isinstance(top_deps, list):
            deps.extend(d for d in top_deps if isinstance(d, str))
    top_opt = data.get("optional-dependencies")
    if isinstance(top_opt, dict):
        for group in top_opt.values():
            if isinstance(group, list):
                deps.extend(d for d in group if isinstance(d, str))
    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, dict):
        for group in dep_groups.values():
            if isinstance(group, list):
                deps.extend(d for d in group if isinstance(d, str))
    tool_uv = data.get("tool", {}).get("uv") if isinstance(data.get("tool"), dict) else None
    if isinstance(tool_uv, dict):
        uv_dev = tool_uv.get("dev-dependencies")
        if isinstance(uv_dev, list):
            deps.extend(d for d in uv_dev if isinstance(d, str))
    build_sys = data.get("build-system")
    if isinstance(build_sys, dict):
        reqs = build_sys.get("requires")
        if isinstance(reqs, list):
            deps.extend(d for d in reqs if isinstance(d, str))
    return deps


def find_banned_py_dep(text: str, name_lower: str) -> str | None:
    banned_norm = {normalize_pkg(p) for p in BANNED_PY_DEPS_SET}

    if name_lower == "requirements.txt":
        cleaned = strip_toml_comments(text)
        for line in cleaned.splitlines():
            s = line.strip()
            if not s or s.startswith("-"):
                continue
            m = DEP_SPEC_RE.match(s)
            if m and normalize_pkg(m.group(1)) in banned_norm:
                return m.group(1)
        return None

    if name_lower in ("pyproject.toml", "uv.lock"):
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            data = None

        if data is not None:
            if name_lower == "uv.lock":
                packages = data.get("package")
                if isinstance(packages, list):
                    for pkg in packages:
                        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                            if normalize_pkg(pkg["name"]) in banned_norm:
                                return pkg["name"]
                return None
            else:
                for spec in _extract_pyproject_deps(data):
                    m = DEP_SPEC_RE.match(spec)
                    if m and normalize_pkg(m.group(1)) in banned_norm:
                        return m.group(1)
                return None

        # Fallback for partial edit_file replacements that are not a complete TOML document
        cleaned = strip_toml_comments(text)
        if name_lower == "uv.lock":
            for m in UV_LOCK_NAME_RE.finditer(cleaned):
                if normalize_pkg(m.group(1)) in banned_norm:
                    return m.group(1)
        for qm in re.finditer(r'"([^"\n]+)"|\'([^\'\n]+)\'', cleaned):
            spec = qm.group(1) if qm.group(1) is not None else qm.group(2)
            sm = PARTIAL_DEP_SPEC_RE.match(spec)
            if sm and normalize_pkg(sm.group(1)) in banned_norm:
                return sm.group(1)
    return None


def _try_consume_rust_raw_string(text: str, i: int) -> int | None:
    """If text[i:] begins a Rust raw string (r#, br#, cr#), return end index after closing quotes."""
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
    if end == -1:
        return n
    return end + len(close)


def _try_consume_rust_char(text: str, i: int) -> int | None:
    """Consume a Rust char literal (not a lifetime like 'a or 'static)."""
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
        if j < n and text[j] == "'":
            return j + 1
        return None
    if text[i + 1] not in ("'", "\n", "\r") and text[i + 2] == "'":
        return i + 3
    return None


def strip_rust_comments_and_strings(text: str) -> str:
    """Replace Rust comments (// and nested /* */) and string/char literal interiors with spaces."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        # Line comment
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        # Nested block comment
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
            continue
        # Raw strings (r"...", r#"..."#, br"...", cr"...")
        raw_end = _try_consume_rust_raw_string(text, i)
        if raw_end is not None and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            segment = text[i:raw_end]
            out.append("".join("\n" if c == "\n" else " " for c in segment))
            i = raw_end
            continue
        # Normal / byte / c-string
        if ch == '"' or (ch in ("b", "c") and i + 1 < n and text[i + 1] == '"' and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"))):
            if ch != '"':
                out.append(" ")
                i += 1
            out.append(" ")
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    out.append(" " if text[i] != "\n" else "\n")
                    out.append("\n" if text[i + 1] == "\n" else " ")
                    i += 2
                    continue
                if text[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        # Char literal (distinguish from lifetimes)
        char_end = _try_consume_rust_char(text, i)
        if char_end is not None:
            out.append(" " * (char_end - i))
            i = char_end
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_rust_cfg_test_blocks(cleaned: str) -> str:
    """Blank out items annotated with #[cfg(test)] from comment/string-stripped Rust code."""
    chars = list(cleaned)
    n = len(cleaned)
    search_pos = 0
    while True:
        m = CFG_TEST_RE.search(cleaned, search_pos)
        if not m:
            break
        pos = m.end()
        # Skip whitespace and any following #[...] attributes before the item
        while pos < n:
            while pos < n and cleaned[pos].isspace():
                pos += 1
            if pos < n and cleaned[pos] == "#" and pos + 1 < n and cleaned[pos + 1] == "[":
                bracket = 1
                pos += 2
                while pos < n and bracket > 0:
                    if cleaned[pos] == "[":
                        bracket += 1
                    elif cleaned[pos] == "]":
                        bracket -= 1
                    pos += 1
                continue
            break

        # Advance to either '{' (block item) or ';' (unit/use/extern item)
        start_blank = m.start()
        end_blank = pos
        depth = 0
        saw_brace = False
        while pos < n:
            c = cleaned[pos]
            if c == "{":
                saw_brace = True
                depth += 1
            elif c == "}":
                if saw_brace:
                    depth -= 1
                    if depth == 0:
                        end_blank = pos + 1
                        break
            elif c == ";" and not saw_brace:
                end_blank = pos + 1
                break
            pos += 1
        else:
            end_blank = n

        for k in range(start_blank, end_blank):
            if chars[k] != "\n":
                chars[k] = " "
        search_pos = max(end_blank, m.end())
    return "".join(chars)


def emit(decision: str = "allow", reason: str = "") -> None:
    payload: dict[str, str] = {"decision": decision}
    if reason:
        payload["reason"] = reason
    sys.stdout.write(json.dumps(payload))
    sys.exit(0)


def collect_written_text(args: dict) -> str:
    parts: list[str] = []
    if isinstance(args.get("Content"), str):
        parts.append(args["Content"])
    if isinstance(args.get("Replacement"), str):
        parts.append(args["Replacement"])
    if isinstance(args.get("Edits"), list):
        for edit in args["Edits"]:
            if isinstance(edit, dict) and isinstance(edit.get("Replacement"), str):
                parts.append(edit["Replacement"])
    return "\n".join(parts)


def normalize_rel(path_str: str, workspace_paths: list[str]) -> str:
    norm = path_str.replace("\\", "/")
    for ws in workspace_paths:
        ws_norm = ws.replace("\\", "/").rstrip("/") + "/"
        if norm.lower().startswith(ws_norm.lower()):
            return norm[len(ws_norm):]
    return norm


def strip_dart_comments(text: str) -> str:
    """Remove Dart // and /* */ comments while preserving string literals and newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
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
        if ch in ('"', "'"):
            quote = text[i : i + 3] if text[i : i + 3] == ch * 3 else ch
            out.append(quote)
            i += len(quote)
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    out.append(text[i : i + 2])
                    i += 2
                    continue
                if text.startswith(quote, i):
                    out.append(quote)
                    i += len(quote)
                    break
                out.append(text[i])
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def find_banned_flutter_dep(text: str) -> str | None:
    cleaned = strip_toml_comments(text)
    m = BANNED_FLUTTER_DEPS_RE.search(cleaned)
    return m.group(1) if m else None


def check_file_write(args: dict, workspace_paths: list[str]) -> None:
    path_str = args.get("Path", "")
    if not isinstance(path_str, str) or not path_str:
        emit("allow")

    rel = normalize_rel(path_str, workspace_paths)
    # Only enforce repo rules inside active workspace (allow artifacts/scratch outside workspace)
    in_workspace = any(
        path_str.replace("\\", "/").lower().startswith(ws.replace("\\", "/").rstrip("/").lower() + "/")
        for ws in workspace_paths
    )
    if not in_workspace:
        emit("allow")

    p = Path(rel)
    name_lower = p.name.lower()
    ext_lower = p.suffix.lower()

    # 1. Block forbidden secret/binary artifact filenames and extensions (outside test fixtures)
    is_test_fixture = any(part in ("tests", "test", "fixtures", "evals") for part in p.parts)
    if name_lower in FORBIDDEN_FILENAMES and not is_test_fixture:
        emit("deny", f"Nuka security guardrail: refusing to write sensitive artifact '{rel}'.")
    if ext_lower in FORBIDDEN_EXTENSIONS and not is_test_fixture:
        emit("deny", f"Nuka security guardrail: forbidden file extension '{ext_lower}' for '{rel}'.")

    text = collect_written_text(args)
    if not text:
        emit("allow")

    # 2. Secret & personal email scan (skip hook itself)
    if not rel.startswith(".agents/hooks/"):
        for rx, msg, allow_in_fixture in SECRET_PATTERNS:
            if allow_in_fixture and is_test_fixture:
                continue
            for m in rx.finditer(text):
                matched = m.group(0)
                if not allow_in_fixture and ("EXAMPLE" in matched or "REDACTED" in matched):
                    continue
                emit("deny", f"Nuka security guardrail: {msg} in '{rel}'.")

    # 3. License / banned dependency scan in manifests
    if name_lower == "cargo.toml" and BANNED_RUST_DEPS.search(strip_toml_comments(text)):
        emit("deny", f"Nuka license/crypto guardrail: banned aws-lc-* crate detected in '{rel}'. Use rustls + ring.")
    if name_lower in ("pyproject.toml", "requirements.txt", "uv.lock") and not rel.startswith(("evals/", "tools/")):
        banned_py = find_banned_py_dep(text, name_lower)
        if banned_py:
            emit("deny", f"Nuka license guardrail: banned Python dependency '{banned_py}' in '{rel}'.")
    if name_lower == "pubspec.yaml" and rel.startswith("client_flutter/"):
        banned_fl = find_banned_flutter_dep(text)
        if banned_fl:
            emit("deny", f"Nuka Flutter guardrail: banned dependency '{banned_fl}' in '{rel}'.")
    if ext_lower == ".dart" and rel.startswith("client_flutter/lib/"):
        if DART_TEXT_SCALER_NO_SCALING_RE.search(strip_dart_comments(text)):
            emit("deny", f"Nuka a11y guardrail: TextScaler.noScaling is banned in '{rel}' (WCAG 1.4.4/1.4.10).")

    # 4. Hygiene check (0 U+2014 / U+2013 / U+2713 / emojis) in docs/, design/, assets/, l10n/, root legal files
    hygiene_roots = ("docs/", "design/", "assets/", "client_flutter/lib/l10n/")
    root_legal = {"license", "notice", "security.md", "contributing.md", "commercial_license.md", "agents.md"}
    if rel.startswith(hygiene_roots) or (len(p.parts) == 1 and name_lower in root_legal):
        if FORBIDDEN_UNICODE.search(text) or EMOJI_RE.search(text):
            emit(
                "deny",
                f"Nuka hygiene guardrail: forbidden Unicode (U+2014, U+2013, U+2713) or emoji detected in '{rel}'. Use ASCII '-' and SVG icons.",
            )

    # 5. Deterministic clock check in core/ Rust code (outside SystemClock implementation, tests, comments, #[cfg(test)])
    if ext_lower == ".rs" and rel.startswith(("core/", "packs/", "bins/")):
        allowed_clock_file = name_lower in ("clock.rs", "system_clock.rs") or "tests" in p.parts
        if not allowed_clock_file:
            prod_code = strip_rust_cfg_test_blocks(strip_rust_comments_and_strings(text))
            if RUST_DIRECT_CLOCK.search(prod_code):
                emit(
                    "deny",
                    f"Nuka determinism guardrail: direct wall-clock call detected in '{rel}'. Inject nuka_ports::Clock instead.",
                )

    emit("allow")


def check_command(args: dict) -> None:
    cmd = args.get("CommandLine", "")
    if not isinstance(cmd, str) or not cmd:
        emit("allow")
    for rx, decision, reason in DANGEROUS_COMMANDS:
        if rx.search(cmd):
            emit(decision, f"Nuka command guardrail: {reason}")
    emit("allow")


def main() -> None:
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
    except Exception:
        emit("allow")

    tool_call = data.get("toolCall") or {}
    tool_name = tool_call.get("name", "")
    args = tool_call.get("args") or {}
    workspace_paths = data.get("workspacePaths") or []

    if tool_name in ("write_file", "edit_file"):
        check_file_write(args, workspace_paths)
    elif tool_name == "run_command":
        check_command(args)

    emit("allow")


if __name__ == "__main__":
    main()
