#!/usr/bin/env python3
"""Verify Nuka legal root files, NOTICE MPL-2.0 entries, and Cargo/Python/deny.toml bans."""

from __future__ import annotations

import argparse
import os
import re
import sys
import tomllib
from pathlib import Path

REQUIRED_LEGAL_FILES = (
    "LICENSE",
    "COMMERCIAL_LICENSE.md",
    "NOTICE",
    "SECURITY.md",
    "CONTRIBUTING.md",
)

PLACEHOLDER_RE = re.compile(
    r"\b(?:TBD|TODO|FIXME|INSERT[ _-][A-Z]+|PLACEHOLDER)\b|(?i:lorem ipsum|<your[-_ ][a-z]+>)"
)

MPL_RUST_CRATES = (
    "symphonia",
    "symphonia-core",
    "symphonia-bundle-mp3",
    "symphonia-bundle-flac",
    "symphonia-codec-aac",
    "symphonia-codec-pcm",
    "symphonia-codec-vorbis",
    "symphonia-format-isomp4",
    "symphonia-format-mkv",
    "symphonia-format-ogg",
    "symphonia-format-riff",
    "symphonia-metadata",
    "symphonia-common",
)

MPL_PY_PACKAGES = ("certifi", "tqdm", "pathspec")

ALLOWED_DENY_EXCEPTIONS: dict[str, set[str]] = {
    **{f"{c}@0.6.1": {"MPL-2.0"} for c in MPL_RUST_CRATES},
    "sqlcipher-src@421.0.0": {"blessing", "WTFPL"},
    "sqlcipher-src@422.0.0": {"blessing", "WTFPL"},
}

BANNED_RUST_CRATES = ("aws-lc-sys", "aws-lc-fips-sys", "aws-lc-rs")
BANNED_PY_MODULES = (
    "torchcodec", "chardet", "soundfile", "torch", "torchvision", "torchaudio",
    "kokoro-onnx", "espeakng-loader", "easyocr", "python-bidi", "pymupdf",
    "espeak-ng", "phonemizer", "openwakeword", "av",
    "opencv-python", "opencv-python-headless", "scipy",
)
BANNED_SPDX_TOKENS = (
    "AGPL", "GPL", "LGPL", "CC-BY", "SSPL", "BUSL",
    "EPL", "EUPL", "CPL", "Proprietary", "UNKNOWN",
)
SPDX_TOKEN_SPLIT_RE = re.compile(r"[\s(),/]+")
DEP_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def normalize_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def is_banned_spdx_token(token: str) -> bool:
    up = token.strip().upper()
    if not up:
        return False
    if up in ("UNKNOWN", "PROPRIETARY"):
        return True
    if up.startswith("CC-BY"):
        return True
    return bool(re.match(r"^(?:AGPL|GPL|LGPL|SSPL|BUSL|EPL|EUPL|CPL)(?:[-.]|$)", up))


def read_utf8(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def check_legal_files(root: Path) -> tuple[bool, list[str]]:
    ok = True
    msgs: list[str] = []

    for fname in REQUIRED_LEGAL_FILES:
        fpath = root / fname
        if not fpath.is_file():
            msgs.append(f"[LEGAL] FAIL: Missing required file {fname}")
            ok = False
            continue
        text = read_utf8(fpath)
        if not text.strip():
            msgs.append(f"[LEGAL] FAIL: File is empty: {fname}")
            ok = False
            continue
        m = PLACEHOLDER_RE.search(text)
        if m:
            line_no = text[: m.start()].count("\n") + 1
            msgs.append(f"[LEGAL] FAIL: Unresolved placeholder '{m.group(0)}' in {fname}:{line_no}")
            ok = False
        if fname in {"LICENSE", "COMMERCIAL_LICENSE.md", "NOTICE", "SECURITY.md", "CONTRIBUTING.md"}:
            if "Copyright 2026 Carles Peir" not in text or "@CarlesPV" not in text:
                msgs.append(f"[LEGAL] FAIL: Missing required copyright notice in {fname}")
                ok = False

    # Verify key policy statements
    lic = root / "LICENSE"
    if lic.is_file():
        lic_txt = read_utf8(lic)
        if "PolyForm Noncommercial License 1.0.0" not in lic_txt:
            msgs.append("[LEGAL] FAIL: LICENSE does not reference PolyForm Noncommercial License 1.0.0")
            ok = False
        if "assets/branding_v3/" not in lic_txt or "All Rights Reserved" not in lic_txt:
            msgs.append("[LEGAL] FAIL: LICENSE missing brand All Rights Reserved exclusion note")
            ok = False

    contrib = root / "CONTRIBUTING.md"
    if contrib.is_file():
        c_txt = read_utf8(contrib)
        if "CERRADOS" not in c_txt and "CLOSED" not in c_txt:
            msgs.append("[LEGAL] FAIL: CONTRIBUTING.md missing closed external PR policy")
            ok = False

    notice = root / "NOTICE"
    if notice.is_file():
        n_txt = read_utf8(notice)
        for crate in MPL_RUST_CRATES:
            if crate not in n_txt:
                msgs.append(f"[NOTICE] FAIL: Missing MPL-2.0 Rust crate '{crate}' in NOTICE")
                ok = False
        for pkg in MPL_PY_PACKAGES:
            if pkg not in n_txt:
                msgs.append(f"[NOTICE] FAIL: Missing MPL-2.0 Python package '{pkg}' in NOTICE")
                ok = False
        if "0.6.1" not in n_txt:
            msgs.append("[NOTICE] FAIL: NOTICE missing pinned symphonia version 0.6.1")
            ok = False
        if "All Rights Reserved" not in n_txt and "Todos los Derechos Reservados" not in n_txt:
            msgs.append("[NOTICE] FAIL: NOTICE missing brand All Rights Reserved clause")
            ok = False

    if ok:
        msgs.append("[LEGAL] PASS: All 5 legal root files present, clean, and complete.")
    return ok, msgs


def _collect_cargo_dep_tables(data: dict) -> list[tuple[str, dict, bool]]:
    """Return (section_label, table, is_workspace_deps) tuples."""
    tables: list[tuple[str, dict, bool]] = []
    ws_deps = data.get("workspace", {}).get("dependencies") if isinstance(data.get("workspace"), dict) else None
    if isinstance(ws_deps, dict):
        tables.append(("workspace.dependencies", ws_deps, True))
    for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
        tbl = data.get(sec)
        if isinstance(tbl, dict):
            tables.append((sec, tbl, False))
    targets = data.get("target")
    if isinstance(targets, dict):
        for tname, tval in targets.items():
            if isinstance(tval, dict):
                for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                    tbl = tval.get(sec)
                    if isinstance(tbl, dict):
                        tables.append((f"target.{tname}.{sec}", tbl, False))
    return tables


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


def check_deny_toml(root: Path) -> tuple[bool, list[str]]:
    path = root / "deny.toml"
    if not path.is_file():
        return True, ["[DENY] SKIP: deny.toml not present (pre-code repository)."]

    ok = True
    msgs: list[str] = []
    try:
        data = tomllib.loads(read_utf8(path))
    except tomllib.TOMLDecodeError as exc:
        return False, [f"[DENY] FAIL: Cannot parse deny.toml: {exc}"]

    # Check [bans].deny for banned crates
    bans_deny = data.get("bans", {}).get("deny", []) if isinstance(data.get("bans"), dict) else []
    denied_names: set[str] = set()
    if isinstance(bans_deny, list):
        for entry in bans_deny:
            if isinstance(entry, str):
                denied_names.add(entry.split("@", 1)[0])
            elif isinstance(entry, dict):
                name = entry.get("name") or entry.get("crate")
                if isinstance(name, str):
                    denied_names.add(name.split("@", 1)[0])
    for banned in BANNED_RUST_CRATES:
        if banned not in denied_names:
            msgs.append(f"[DENY] FAIL: Banned crate '{banned}' missing from deny.toml [bans].deny")
            ok = False

    # Check [graph].targets structurally for windows-msvc (ignore comments)
    target_entries: list[str] = []
    graph_targets = data.get("graph", {}).get("targets", []) if isinstance(data.get("graph"), dict) else []
    legacy_targets = data.get("targets", [])
    for src in (graph_targets, legacy_targets):
        if isinstance(src, list):
            for entry in src:
                if isinstance(entry, str):
                    target_entries.append(entry)
                elif isinstance(entry, dict) and isinstance(entry.get("triple"), str):
                    target_entries.append(entry["triple"])
    for triple in target_entries:
        if "windows-msvc" in triple:
            msgs.append(f"[DENY] FAIL: deny.toml targets must not include windows-msvc (found '{triple}')")
            ok = False

    # Check [advisories].unsound = "all"
    advisories = data.get("advisories")
    if not isinstance(advisories, dict) or advisories.get("unsound") != "all":
        msgs.append('[DENY] FAIL: deny.toml must set [advisories] unsound = "all"')
        ok = False

    # Check [licenses].allow token-by-token
    allow_list = data.get("licenses", {}).get("allow", []) if isinstance(data.get("licenses"), dict) else []
    if isinstance(allow_list, list):
        for entry in allow_list:
            if not isinstance(entry, str):
                continue
            for token in SPDX_TOKEN_SPLIT_RE.split(entry):
                if is_banned_spdx_token(token):
                    msgs.append(
                        f"[DENY] FAIL: Banned license token '{token}' found in [licenses].allow entry '{entry}'"
                    )
                    ok = False

    # Validate [licenses].exceptions against exact approved nominal allowlist
    exceptions = data.get("licenses", {}).get("exceptions", []) if isinstance(data.get("licenses"), dict) else []
    if isinstance(exceptions, list):
        for exc in exceptions:
            if not isinstance(exc, dict):
                continue
            crate_spec = str(exc.get("crate") or exc.get("name") or "").strip()
            exc_allow = set(str(a).strip() for a in (exc.get("allow") or []) if isinstance(a, str))
            expected_allow = ALLOWED_DENY_EXCEPTIONS.get(crate_spec)
            if expected_allow is None:
                msgs.append(
                    f"[DENY] FAIL: Unauthorized [licenses].exceptions entry for crate '{crate_spec}'"
                )
                ok = False
            elif not exc_allow.issubset(expected_allow):
                msgs.append(
                    f"[DENY] FAIL: [licenses].exceptions for '{crate_spec}' allows {sorted(exc_allow)}, "
                    f"expected subset of {sorted(expected_allow)}"
                )
                ok = False

    if ok:
        msgs.append("[DENY] PASS: deny.toml conforms to Nuka v5.4.0 policy.")
    return ok, msgs


def _walk_named_files(root: Path, filename: str, skip_extra: set[str] | None = None) -> list[Path]:
    skip = {".git", ".venv", "target", "node_modules", ".dart_tool", "build", "__pycache__"}
    if skip_extra:
        skip |= skip_extra
    hits: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip]
        if filename in filenames:
            hits.append(Path(dirpath) / filename)
    return hits


def check_cargo_manifests(root: Path) -> tuple[bool, list[str]]:
    manifests = _walk_named_files(root, "Cargo.toml")
    if not manifests:
        return True, ["[CARGO] SKIP: No Cargo.toml files present (pre-code repository)."]

    ok = True
    msgs: list[str] = []
    for mf in manifests:
        rel = mf.relative_to(root).as_posix()
        try:
            data = tomllib.loads(read_utf8(mf))
        except tomllib.TOMLDecodeError as exc:
            msgs.append(f"[CARGO] FAIL: Cannot parse {rel}: {exc}")
            ok = False
            continue

        for sec_label, tbl, is_ws_deps in _collect_cargo_dep_tables(data):
            for key, spec in tbl.items():
                real_name = key
                if isinstance(spec, dict) and isinstance(spec.get("package"), str):
                    real_name = spec["package"]
                if real_name in BANNED_RUST_CRATES or key in BANNED_RUST_CRATES:
                    msgs.append(f"[CARGO] FAIL: Banned crate '{real_name}' referenced in {rel} [{sec_label}]")
                    ok = False
                if real_name == "symphonia" or real_name.startswith("symphonia-"):
                    if isinstance(spec, str):
                        if spec.strip() != "=0.6.1":
                            msgs.append(
                                f"[CARGO] FAIL: {real_name} in {rel} [{sec_label}] must be pinned '=0.6.1' with default-features = false"
                            )
                            ok = False
                        else:
                            msgs.append(
                                f"[CARGO] FAIL: {real_name} in {rel} [{sec_label}] must set default-features = false"
                            )
                            ok = False
                    elif isinstance(spec, dict):
                        if not is_ws_deps and spec.get("workspace") is True:
                            if spec.get("default-features") is True:
                                msgs.append(
                                    f"[CARGO] FAIL: {real_name} in {rel} [{sec_label}] must not override default-features = true"
                                )
                                ok = False
                        else:
                            ver = str(spec.get("version", "")).strip()
                            if ver != "=0.6.1":
                                msgs.append(
                                    f"[CARGO] FAIL: {real_name} in {rel} [{sec_label}] must be pinned to '=0.6.1' (got {ver!r})"
                                )
                                ok = False
                            if spec.get("default-features") is not False:
                                msgs.append(
                                    f"[CARGO] FAIL: {real_name} in {rel} [{sec_label}] must set default-features = false"
                                )
                                ok = False

    if ok:
        msgs.append(f"[CARGO] PASS: Checked {len(manifests)} Cargo.toml manifest(s), 0 banned deps.")
    return ok, msgs


def check_pyproject_files(root: Path) -> tuple[bool, list[str]]:
    pyprojects = _walk_named_files(root, "pyproject.toml", {"evals", "tools"})
    uvlocks = _walk_named_files(root, "uv.lock", {"evals", "tools"})
    if not pyprojects and not uvlocks:
        return True, ["[PYTHON] SKIP: No runtime pyproject.toml or uv.lock files present (pre-code repository)."]

    banned_norm = {normalize_pkg(m) for m in BANNED_PY_MODULES}
    ok = True
    msgs: list[str] = []

    for pp in pyprojects:
        rel = pp.relative_to(root).as_posix()
        try:
            data = tomllib.loads(read_utf8(pp))
        except tomllib.TOMLDecodeError as exc:
            msgs.append(f"[PYTHON] FAIL: Cannot parse {rel}: {exc}")
            ok = False
            continue
        for spec in _extract_pyproject_deps(data):
            m = DEP_NAME_RE.match(spec)
            if m and normalize_pkg(m.group(1)) in banned_norm:
                msgs.append(f"[PYTHON] FAIL: Banned runtime module '{m.group(1)}' in {rel}")
                ok = False
            if re.match(r"^\s*pillow\s*==\s*13\.0\.0\b", spec, re.IGNORECASE):
                msgs.append(f"[PYTHON] FAIL: Vulnerable pillow==13.0.0 (CVE-2026-137940) pinned in {rel}")
                ok = False

    for lk in uvlocks:
        rel = lk.relative_to(root).as_posix()
        try:
            data = tomllib.loads(read_utf8(lk))
        except tomllib.TOMLDecodeError as exc:
            msgs.append(f"[PYTHON] FAIL: Cannot parse {rel}: {exc}")
            ok = False
            continue
        packages = data.get("package", [])
        if isinstance(packages, list):
            for pkg in packages:
                if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                    pkg_name = normalize_pkg(pkg["name"])
                    if pkg_name in banned_norm:
                        msgs.append(f"[PYTHON] FAIL: Banned runtime package '{pkg['name']}' in {rel}")
                        ok = False
                    if pkg_name == "pillow" and str(pkg.get("version", "")).strip() == "13.0.0":
                        msgs.append(f"[PYTHON] FAIL: Vulnerable pillow==13.0.0 (CVE-2026-137940) in {rel}")
                        ok = False

    if ok:
        msgs.append(
            f"[PYTHON] PASS: Checked {len(pyprojects)} pyproject.toml and {len(uvlocks)} uv.lock file(s), 0 banned modules."
        )
    return ok, msgs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Nuka legal files, NOTICE MPL-2.0 §3.2 entries, deny.toml, and manifests."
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

    all_ok = True
    all_msgs: list[str] = []
    for fn in (check_legal_files, check_deny_toml, check_cargo_manifests, check_pyproject_files):
        ok, msgs = fn(root)
        all_ok = all_ok and ok
        all_msgs.extend(msgs)

    for m in all_msgs:
        print(m)

    if all_ok:
        print("LICENSE & NOTICE VERIFICATION PASSED.")
        return 0
    print("LICENSE & NOTICE VERIFICATION FAILED.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
