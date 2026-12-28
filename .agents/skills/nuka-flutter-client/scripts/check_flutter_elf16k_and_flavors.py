#!/usr/bin/env python3
"""Check client_flutter/ security posture, flavors, OFL fonts, l10n hygiene, a11y bans,
and Android 16 KB ELF alignment.

Handles pre-code repositories cleanly (reports INFO and exits 0 if client_flutter/
or built .so artifacts are not present yet). Fails non-zero on real violations.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

FORBIDDEN_PLAY_PERMS = (
    "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "MANAGE_EXTERNAL_STORAGE",
)

REQUIRED_OFL_FONTS = (
    "PlusJakartaSans",
    "JetBrainsMono",
)

BANNED_PUBSPEC_DEPS = (
    ("flutter_rust_bridge", "forbidden Rust bridge dependency"),
    ("google_fonts", "forbidden runtime font package"),
    ("firebase_messaging", "forbidden FCM/fcm_blind dependency"),
)

FORBIDDEN_CHARS = {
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

XML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
TEXT_SCALER_BAN_RE = re.compile(r"\bTextScaler\.noScaling\b")


def strip_yaml_comments(text: str) -> str:
    """Remove YAML # comments outside quoted strings while preserving newlines."""
    out: list[str] = []
    for line in text.splitlines():
        in_quote: str | None = None
        i = 0
        res: list[str] = []
        while i < len(line):
            ch = line[i]
            if in_quote is not None:
                res.append(ch)
                if ch == "\\" and in_quote == '"' and i + 1 < len(line):
                    i += 1
                    res.append(line[i])
                elif ch == in_quote:
                    in_quote = None
            elif ch in ('"', "'"):
                in_quote = ch
                res.append(ch)
            elif ch == "#":
                break
            else:
                res.append(ch)
            i += 1
        out.append("".join(res))
    return "\n".join(out)


def strip_dart_comments(text: str) -> str:
    """Remove Dart // and /* */ comments while preserving strings and newlines."""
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


def check_pubspec(flutter_dir: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    pubspec = flutter_dir / "pubspec.yaml"
    if not pubspec.is_file():
        notes.append("INFO: client_flutter/pubspec.yaml not present yet.")
        return errors, notes

    raw = pubspec.read_text(encoding="utf-8", errors="replace")
    cleaned = strip_yaml_comments(raw)
    for dep, desc in BANNED_PUBSPEC_DEPS:
        if re.search(rf"^\s*{re.escape(dep)}\s*:", cleaned, re.MULTILINE):
            errors.append(f"ERROR: {desc} '{dep}' found in pubspec.yaml.")
    if re.search(r"\bfcm_blind\b", cleaned, re.IGNORECASE):
        errors.append("ERROR: forbidden 'fcm_blind' reference found outside comments in pubspec.yaml.")

    fonts_dir = flutter_dir / "assets" / "fonts"
    if fonts_dir.is_dir():
        font_files = [p.name for p in fonts_dir.iterdir() if p.is_file()]
        joined = " ".join(font_files).replace("-", "").replace("_", "").lower()
        for expected in REQUIRED_OFL_FONTS:
            if expected.lower() not in joined:
                errors.append(f"ERROR: OFL font family missing in assets/fonts/: {expected}")
        notes.append(f"OK: inspected {len(font_files)} file(s) in assets/fonts/.")
    else:
        notes.append("WARN: client_flutter/assets/fonts/ not present yet (bundle OFL fonts locally).")

    return errors, notes


def check_android_manifests(flutter_dir: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    android_src = flutter_dir / "android" / "app" / "src"
    if not android_src.is_dir():
        notes.append("INFO: client_flutter/android/app/src not present yet.")
        return errors, notes

    manifests = sorted(android_src.rglob("AndroidManifest.xml"))
    if not manifests:
        notes.append("INFO: no AndroidManifest.xml files found yet.")
        return errors, notes

    main_manifest = android_src / "main" / "AndroidManifest.xml"
    if main_manifest.is_file():
        main_text = XML_COMMENT_RE.sub("", main_manifest.read_text(encoding="utf-8", errors="replace"))
        for attr, expected_msg in (
            ('android:allowBackup="false"', 'android:allowBackup="false"'),
            ('android:usesCleartextTraffic="false"', 'android:usesCleartextTraffic="false"'),
            ('android:fullBackupContent="false"', 'android:fullBackupContent="false"'),
        ):
            if attr not in main_text:
                errors.append(f"ERROR: {main_manifest} must explicitly set {expected_msg}.")
        if not errors:
            notes.append(
                'OK: main AndroidManifest.xml sets allowBackup="false", '
                'usesCleartextTraffic="false", and fullBackupContent="false".'
            )

    for manifest in manifests:
        text = XML_COMMENT_RE.sub("", manifest.read_text(encoding="utf-8", errors="replace"))
        rel = manifest.relative_to(flutter_dir).as_posix().lower()
        if "play_store" in rel or "playstore" in rel:
            for perm in FORBIDDEN_PLAY_PERMS:
                if perm in text:
                    errors.append(f"ERROR: play_store manifest {manifest} contains forbidden {perm}.")
            notes.append(f"OK: checked play_store manifest {rel}.")
        if "direct_mdm" not in rel and "play_store" not in rel and "playstore" not in rel:
            if "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" in text:
                errors.append(
                    f"ERROR: shared manifest {manifest} declares REQUEST_IGNORE_BATTERY_OPTIMIZATIONS "
                    "(must be restricted to direct_mdm flavor only)."
                )
    return errors, notes


def check_flag_secure(flutter_dir: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    lib_dir = flutter_dir / "lib"
    android_dir = flutter_dir / "android"
    if not lib_dir.is_dir() and not android_dir.is_dir():
        return errors, notes

    found = False
    for base, exts in ((android_dir, {".kt", ".java"}), (lib_dir, {".dart"})):
        if not base.is_dir():
            continue
        for f in base.rglob("*"):
            if f.is_file() and f.suffix.lower() in exts:
                raw = f.read_text(encoding="utf-8", errors="replace")
                content = strip_dart_comments(raw)
                if "FLAG_SECURE" in content:
                    found = True
                    break
        if found:
            break

    if found:
        notes.append("OK: FLAG_SECURE usage detected in client_flutter/ (outside comments).")
    else:
        notes.append("WARN: FLAG_SECURE not detected yet (required for Pendientes & sensitive Ajustes).")
    return errors, notes


def check_arb_l10n(flutter_dir: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    l10n_dir = flutter_dir / "lib" / "l10n"
    if not l10n_dir.is_dir():
        notes.append("INFO: client_flutter/lib/l10n not present yet.")
        return errors, notes

    arb_files = sorted(l10n_dir.glob("*.arb"))
    if not arb_files:
        notes.append("INFO: no .arb files found in client_flutter/lib/l10n/.")
        return errors, notes

    keys_by_locale: dict[str, set[str]] = {}
    for arb in arb_files:
        raw = arb.read_text(encoding="utf-8", errors="replace")
        rel = arb.relative_to(flutter_dir).as_posix()
        for ch, label in FORBIDDEN_CHARS.items():
            if ch in raw:
                errors.append(f"ERROR: forbidden {label} in {rel}")
        for m in EMOJI_RE.finditer(raw):
            ch = m.group(0)
            if ch not in FORBIDDEN_CHARS:
                errors.append(f"ERROR: forbidden emoji U+{ord(ch):04X} in {rel}")
                break
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            errors.append(f"ERROR: invalid JSON in {rel}: {exc}")
            continue
        if isinstance(data, dict):
            msg_keys = {k for k in data.keys() if not k.startswith("@")}
            locale_name = arb.stem
            keys_by_locale[locale_name] = msg_keys

    es_key = next((k for k in keys_by_locale if k.endswith("_es") or k == "es"), None)
    en_key = next((k for k in keys_by_locale if k.endswith("_en") or k == "en"), None)
    if es_key and en_key:
        missing_in_en = sorted(keys_by_locale[es_key] - keys_by_locale[en_key])
        missing_in_es = sorted(keys_by_locale[en_key] - keys_by_locale[es_key])
        if missing_in_en:
            errors.append(f"ERROR: .arb keys missing in {en_key}.arb: {missing_in_en}")
        if missing_in_es:
            errors.append(f"ERROR: .arb keys missing in {es_key}.arb: {missing_in_es}")
        if not missing_in_en and not missing_in_es:
            notes.append(f"OK: ES/EN .arb key parity verified ({len(keys_by_locale[es_key])} key(s)).")
    else:
        notes.append(f"INFO: scanned {len(arb_files)} .arb file(s); waiting for symmetric ES/EN pair.")

    return errors, notes


def check_text_scaler_ban(flutter_dir: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    lib_dir = flutter_dir / "lib"
    if not lib_dir.is_dir():
        return errors, notes

    hits = 0
    count = 0
    for f in sorted(lib_dir.rglob("*.dart")):
        if not f.is_file():
            continue
        count += 1
        cleaned = strip_dart_comments(f.read_text(encoding="utf-8", errors="replace"))
        for m in TEXT_SCALER_BAN_RE.finditer(cleaned):
            hits += 1
            lineno = cleaned.count("\n", 0, m.start()) + 1
            rel = f.relative_to(flutter_dir).as_posix()
            errors.append(f"ERROR: banned TextScaler.noScaling in {rel}:{lineno} (WCAG 1.4.4/1.4.10).")
    if hits == 0:
        notes.append(f"OK: zero TextScaler.noScaling across {count} Dart file(s) in client_flutter/lib/.")
    return errors, notes


def check_elf_16k(so_dir: Path, allow_missing_readelf: bool = False) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    if not so_dir.is_dir():
        notes.append(f"INFO: ELF scan directory does not exist: {so_dir}")
        return errors, notes

    so_files = sorted(so_dir.rglob("*.so"))
    if not so_files:
        notes.append(f"INFO: no .so files found under {so_dir}.")
        return errors, notes

    readelf = shutil.which("readelf") or shutil.which("llvm-readelf")
    if not readelf:
        msg = (
            f"readelf/llvm-readelf not found in PATH; cannot verify 16 KB ELF alignment "
            f"for {len(so_files)} .so file(s)."
        )
        if allow_missing_readelf:
            notes.append(f"WARN: {msg} (--allow-missing-readelf set)")
        else:
            errors.append(f"ERROR: {msg}")
        return errors, notes

    for so_path in so_files:
        proc = subprocess.run(
            [readelf, "-lW", str(so_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(f"ERROR: {readelf} failed on {so_path}: {proc.stderr.strip()}")
            continue
        for line in proc.stdout.splitlines():
            if line.strip().startswith("LOAD"):
                parts = line.split()
                align_hex = parts[-1]
                try:
                    align_val = int(align_hex, 16)
                except ValueError:
                    errors.append(f"ERROR: cannot parse LOAD alignment {align_hex!r} in {so_path}")
                    continue
                if align_val < 0x4000 or align_val % 0x4000 != 0:
                    errors.append(
                        f"ERROR: {so_path} has non-16KB LOAD alignment {align_hex} (need >= 0x4000)."
                    )
    if not errors:
        notes.append(f"OK: verified 16 KB ELF LOAD alignment on {len(so_files)} .so file(s).")
    return errors, notes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", "--root", dest="repo_root", type=Path, default=Path("."))
    parser.add_argument(
        "--so-dir",
        type=Path,
        default=None,
        help="Optional directory of unpacked Android .so binaries to verify 16 KB ELF alignment.",
    )
    parser.add_argument(
        "--allow-missing-readelf",
        action="store_true",
        help="Warn instead of failing when .so files exist and neither readelf nor llvm-readelf is installed.",
    )
    args = parser.parse_args()
    repo_root = args.repo_root.resolve()
    flutter_dir = repo_root / "client_flutter"

    errors: list[str] = []
    notes: list[str] = []

    if not flutter_dir.is_dir():
        notes.append("INFO: client_flutter/ directory not present yet (pre-code state).")
    else:
        for fn in (
            check_pubspec,
            check_android_manifests,
            check_flag_secure,
            check_arb_l10n,
            check_text_scaler_ban,
        ):
            e, n = fn(flutter_dir)
            errors.extend(e)
            notes.extend(n)

    if args.so_dir is not None:
        e, n = check_elf_16k(args.so_dir.resolve(), allow_missing_readelf=args.allow_missing_readelf)
        errors.extend(e)
        notes.extend(n)

    for note in notes:
        print(note)
    for err in errors:
        print(err, file=sys.stderr)

    if errors:
        print(f"FAIL: {len(errors)} violation(s) detected.", file=sys.stderr)
        return 1
    print("PASS: Flutter flavor, manifest, font, l10n, a11y, and ELF check completed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
