#!/usr/bin/env python3
"""Check client_flutter/ security posture, flavors, OFL fonts, and Android 16 KB ELF alignment.

Handles pre-code repositories cleanly (reports INFO and exits 0 if client_flutter/
or built .so artifacts are not present yet). Fails non-zero on real violations.
"""

from __future__ import annotations

import argparse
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


def check_pubspec(flutter_dir: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    pubspec = flutter_dir / "pubspec.yaml"
    if not pubspec.is_file():
        notes.append("INFO: client_flutter/pubspec.yaml not present yet.")
        return errors, notes

    text = pubspec.read_text(encoding="utf-8", errors="replace")
    if re.search(r"^\s*flutter_rust_bridge\s*:", text, re.MULTILINE):
        errors.append("ERROR: forbidden dependency 'flutter_rust_bridge' found in pubspec.yaml.")
    if re.search(r"^\s*google_fonts\s*:", text, re.MULTILINE):
        errors.append("ERROR: forbidden runtime font package 'google_fonts' found in pubspec.yaml.")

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
        main_text = main_manifest.read_text(encoding="utf-8", errors="replace")
        if 'android:allowBackup="false"' not in main_text:
            errors.append(
                f"ERROR: {main_manifest} must explicitly set android:allowBackup=\"false\"."
            )
        else:
            notes.append("OK: main AndroidManifest.xml sets android:allowBackup=\"false\".")

    for manifest in manifests:
        text = manifest.read_text(encoding="utf-8", errors="replace")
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
                content = f.read_text(encoding="utf-8", errors="replace")
                if "FLAG_SECURE" in content:
                    found = True
                    break
        if found:
            break

    if found:
        notes.append("OK: FLAG_SECURE usage detected in client_flutter/.")
    else:
        notes.append("WARN: FLAG_SECURE not detected yet (required for Pendientes & sensitive Ajustes).")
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
        for fn in (check_pubspec, check_android_manifests, check_flag_secure):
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
    print("PASS: Flutter flavor, manifest, font, and ELF check completed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
