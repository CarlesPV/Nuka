#!/usr/bin/env python3
"""Validate models.lock.json schema/hashes and worker pyproject.toml/uv.lock hygiene.

Handles pre-code repositories cleanly (reports SKIP/INFO and exits 0 when
models.lock.json or workers/ do not exist yet). Fails non-zero on real violations.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pickletools
import re
import sys
import tomllib
from pathlib import Path

HDF5_MAGIC = b"\x89HDF\r\n\x1a\n"
PICKLE_CONSTRUCT_OPS = {
    "GLOBAL",
    "STACK_GLOBAL",
    "REDUCE",
    "BUILD",
    "EMPTY_DICT",
    "EMPTY_LIST",
    "EMPTY_TUPLE",
    "MARK",
    "PROTO",
    "PUT",
    "BINPUT",
    "LONG_BINPUT",
    "MEMOIZE",
    "APPEND",
    "APPENDS",
    "SETITEM",
    "SETITEMS",
    "BINGET",
    "LONG_BINGET",
    "SHORT_BINSTRING",
    "SHORT_BINUNICODE",
    "BINUNICODE",
    "BINUNICODE8",
    "NEWOBJ",
    "NEWOBJ_EX",
    "INST",
    "OBJ",
}

BANNED_PY_DEPS = {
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
    "openwakeword",
    "av",
    "opencv-python",
    "opencv-python-headless",
    "scipy",
}

BANNED_EXTS = {
    ".pkl",
    ".pt",
    ".ckpt",
    ".joblib",
    ".h5",
    ".hdf5",
    ".keras",
    ".dill",
    ".cloudpickle",
    ".mar",
}

EXPECTED_WORKERS = (
    "rag_ner_worker_py",
    "doc_ingest_worker_py",
    "media_batch_worker_py",
)

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
DEP_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def normalize_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _looks_like_pickle(path: Path) -> bool:
    """Detect pickle streams (protocols 0-5) without false-positiving on binary protobuf/weights."""
    try:
        raw = path.read_bytes() if path.stat().st_size <= 2 * 1024 * 1024 else path.open("rb").read(2 * 1024 * 1024)
    except OSError:
        return False
    if not raw:
        return False

    # Protocols 2-5 start with PROTO (0x80) followed by protocol version 2..5
    if len(raw) >= 2 and raw[0] == 0x80 and 2 <= raw[1] <= 5:
        try:
            ops = 0
            for op, _arg, _pos in pickletools.genops(raw):
                ops += 1
                if op.name == "STOP" and ops >= 2:
                    return True
                if ops >= 256:
                    return True
        except ValueError:
            return False
        return False

    # Protocols 0-1: require clean parse to STOP with >= 2 ops and at least one construct opcode
    if raw[0:1] in (b"(", b"}", b"]", b"c", b"g", b"I", b"S", b"V", b"K", b"N", b"p", b"a", b"s", b"t", b"e"):
        try:
            ops = 0
            saw_construct = False
            for op, _arg, _pos in pickletools.genops(raw):
                ops += 1
                if op.name in PICKLE_CONSTRUCT_OPS:
                    saw_construct = True
                if op.name == "STOP":
                    return ops >= 2 and saw_construct
                if ops >= 512:
                    return saw_construct
        except ValueError:
            return False
    return False


def check_artifact_magic(label: str, rel_path: str, file_path: Path) -> list[str]:
    errs: list[str] = []
    ext = file_path.suffix.lower()
    name = file_path.name.lower()
    try:
        size = file_path.stat().st_size
        with file_path.open("rb") as fh:
            head = fh.read(16)
    except OSError as exc:
        return [f"ERROR: {label} cannot read {rel_path}: {exc}"]

    if ext == ".gguf":
        if not head.startswith(b"GGUF"):
            errs.append(f"ERROR: {label} .gguf file missing GGUF magic header: {rel_path}")
    elif ext == ".onnx":
        if size == 0:
            errs.append(f"ERROR: {label} .onnx file is empty: {rel_path}")
        elif head.startswith(HDF5_MAGIC):
            errs.append(f"ERROR: {label} .onnx file contains HDF5 magic header: {rel_path}")
        elif _looks_like_pickle(file_path):
            errs.append(f"ERROR: {label} .onnx file contains pickle opcodes: {rel_path}")
    elif name == "voices-v1.0.bin" or ext in (".pth", ".bin"):
        if head.startswith(HDF5_MAGIC):
            errs.append(f"ERROR: {label} binary file contains HDF5 magic header: {rel_path}")
        elif _looks_like_pickle(file_path):
            errs.append(f"ERROR: {label} binary file contains pickle opcodes: {rel_path}")
    return errs


def check_models_lock(repo_root: Path, verify_files: bool) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    lock_candidates = [repo_root / "models.lock.json", repo_root / "config" / "models.lock.json"]
    lock_path = next((p for p in lock_candidates if p.is_file()), None)
    if lock_path is None:
        notes.append("INFO: models.lock.json not present yet (pre-code state).")
        return errors, notes

    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"ERROR: cannot parse {lock_path}: {exc}")
        return errors, notes

    if not isinstance(data, dict):
        errors.append(f"ERROR: {lock_path} root must be a JSON object.")
        return errors, notes

    entries: list[tuple[str, dict]] = []
    if isinstance(data.get("artifacts"), list):
        for idx, item in enumerate(data["artifacts"]):
            if isinstance(item, dict):
                entries.append((f"artifacts[{idx}]", item))
    elif isinstance(data.get("models"), dict):
        for key, item in data["models"].items():
            if isinstance(item, dict):
                entries.append((f"models.{key}", item))
    elif isinstance(data.get("models"), list):
        for idx, item in enumerate(data["models"]):
            if isinstance(item, dict):
                entries.append((f"models[{idx}]", item))
    else:
        for key, item in data.items():
            if isinstance(item, dict) and ("sha256" in item or "path" in item):
                entries.append((key, item))

    if not entries:
        errors.append(f"ERROR: {lock_path} contains no artifact entries.")
        return errors, notes

    for label, entry in entries:
        digest = str(entry.get("sha256", "")).strip()
        rel_path = str(entry.get("path", "")).strip()
        if not HEX64_RE.match(digest):
            errors.append(f"ERROR: {label} has invalid or missing sha256 digest: {digest!r}")
        if rel_path:
            ext = Path(rel_path).suffix.lower()
            if ext in BANNED_EXTS:
                errors.append(f"ERROR: {label} references banned unsafe extension: {rel_path}")
            if verify_files:
                file_path = repo_root / rel_path
                if not file_path.is_file():
                    errors.append(f"ERROR: {label} missing file on disk: {rel_path}")
                else:
                    actual = sha256_file(file_path)
                    if actual.lower() != digest.lower():
                        errors.append(
                            f"ERROR: {label} SHA-256 mismatch for {rel_path}: "
                            f"expected {digest.lower()}, got {actual.lower()}"
                        )
                    errors.extend(check_artifact_magic(label, rel_path, file_path))
    notes.append(f"OK: validated {len(entries)} entries in {lock_path.relative_to(repo_root)}.")
    return errors, notes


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


def check_worker_file(path: Path, is_lock: bool) -> list[str]:
    errors: list[str] = []
    banned_norm = {normalize_pkg(p) for p in BANNED_PY_DEPS}
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    except tomllib.TOMLDecodeError as exc:
        return [f"ERROR: cannot parse TOML {path}: {exc}"]

    if is_lock:
        packages = data.get("package", [])
        if isinstance(packages, list):
            for pkg in packages:
                if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                    if normalize_pkg(pkg["name"]) in banned_norm:
                        errors.append(f"ERROR: banned package {pkg['name']!r} found in {path}")
    else:
        for spec in _extract_pyproject_deps(data):
            m = DEP_NAME_RE.match(spec)
            if m:
                pkg = normalize_pkg(m.group(1))
                if pkg in banned_norm:
                    errors.append(f"ERROR: banned dependency {m.group(1)!r} in {path}")
    return errors


def check_workers(repo_root: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    workers_dir = repo_root / "workers"
    if not workers_dir.is_dir():
        notes.append("INFO: workers/ directory not present yet (pre-code state).")
        return errors, notes

    found_any = False
    for worker in EXPECTED_WORKERS:
        wdir = workers_dir / worker
        if not wdir.is_dir():
            notes.append(f"INFO: worker directory not present yet: workers/{worker}")
            continue
        found_any = True
        pyproject = wdir / "pyproject.toml"
        uvlock = wdir / "uv.lock"
        if pyproject.is_file():
            errors.extend(check_worker_file(pyproject, is_lock=False))
            notes.append(f"OK: scanned workers/{worker}/pyproject.toml")
        else:
            errors.append(f"ERROR: missing workers/{worker}/pyproject.toml")
        if uvlock.is_file():
            errors.extend(check_worker_file(uvlock, is_lock=True))
            notes.append(f"OK: scanned workers/{worker}/uv.lock")
        else:
            notes.append(f"WARN: workers/{worker}/uv.lock missing (run uv lock before CI).")
        for dirpath, dirnames, filenames in os.walk(wdir, followlinks=False):
            dirnames[:] = [d for d in sorted(dirnames) if d not in (".venv", "__pycache__")]
            base = Path(dirpath)
            for fname in sorted(filenames):
                candidate = base / fname
                if candidate.suffix.lower() in BANNED_EXTS:
                    errors.append(f"ERROR: banned unsafe artifact in worker dir: {candidate}")

    if not found_any:
        notes.append("INFO: no expected worker directories found inside workers/ yet.")
    return errors, notes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", "--root", dest="repo_root", type=Path, default=Path("."))
    parser.add_argument(
        "--verify-hashes",
        action="store_true",
        help="Compute SHA-256 of artifact files on disk (slow on multi-GB weights).",
    )
    args = parser.parse_args()
    repo_root = args.repo_root.resolve()

    all_errors: list[str] = []
    all_notes: list[str] = []

    e1, n1 = check_models_lock(repo_root, args.verify_hashes)
    e2, n2 = check_workers(repo_root)
    all_errors.extend(e1 + e2)
    all_notes.extend(n1 + n2)

    for note in all_notes:
        print(note)
    for err in all_errors:
        print(err, file=sys.stderr)

    if all_errors:
        print(f"FAIL: {len(all_errors)} violation(s) detected.", file=sys.stderr)
        return 1
    print("PASS: models lock and Python worker hygiene check completed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
