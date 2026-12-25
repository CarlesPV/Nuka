#!/usr/bin/env python3
"""Validate models.lock.json schema, SHA-256 digests, and binary magic headers.

Supports --allow-pending for Phase 0 pre-download state (all-zero sha256 placeholders
with status="pending_download"). Without --allow-pending, placeholders fail closed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pickletools
import re
import sys
from pathlib import Path

HDF5_MAGIC = b"\x89HDF\r\n\x1a\n"
GGML_MAGICS = (b"lmgg", b"ggml", b"ggjt", b"ggmf", b"ggla")
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ZERO64 = "0" * 64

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


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _looks_like_pickle(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            raw = fh.read(2 * 1024 * 1024)
    except OSError:
        return False
    if not raw:
        return False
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


def check_magic(label: str, fmt: str, file_path: Path) -> list[str]:
    errors: list[str] = []
    try:
        size = file_path.stat().st_size
        with file_path.open("rb") as fh:
            head = fh.read(16)
    except OSError as exc:
        return [f"ERROR: {label} unreadable {file_path}: {exc}"]

    if size == 0:
        return [f"ERROR: {label} empty file: {file_path}"]
    if head.startswith(HDF5_MAGIC):
        return [f"ERROR: {label} contains HDF5 magic header: {file_path}"]

    ext = file_path.suffix.lower()
    if fmt == "gguf" or ext == ".gguf":
        if not head.startswith(b"GGUF"):
            errors.append(f"ERROR: {label} missing GGUF magic header: {file_path}")
    elif fmt == "ggml-bin":
        if head[:4] not in GGML_MAGICS and not head.startswith(b"GGUF"):
            errors.append(f"ERROR: {label} unexpected GGML magic header {head[:4]!r}: {file_path}")
    elif fmt == "onnx" or ext == ".onnx":
        if _looks_like_pickle(file_path):
            errors.append(f"ERROR: {label} ONNX file contains pickle opcodes: {file_path}")
    elif fmt == "voices-bin" or file_path.name.lower() == "voices-v1.0.bin":
        if _looks_like_pickle(file_path):
            errors.append(f"ERROR: {label} voices binary contains pickle opcodes: {file_path}")
    elif fmt == "jinja" or ext == ".jinja":
        try:
            file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"ERROR: {label} invalid UTF-8 Jinja template: {exc}")
    return errors


def validate_lock(lock_path: Path, repo_root: Path, allow_pending: bool, verify_files: bool) -> int:
    if not lock_path.is_file():
        sys.stderr.write(f"ERROR: lock file not found: {lock_path}\n")
        return 1
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"ERROR: invalid JSON in {lock_path}: {exc}\n")
        return 1
    if not isinstance(data, dict) or not isinstance(data.get("artifacts"), list):
        sys.stderr.write(f"ERROR: {lock_path} must contain an object with an 'artifacts' list.\n")
        return 1

    artifacts = data["artifacts"]
    if not artifacts:
        sys.stderr.write(f"ERROR: {lock_path} contains zero artifacts.\n")
        return 1

    errors: list[str] = []
    seen_ids: set[str] = set()
    pending_count = 0
    verified_count = 0

    for idx, entry in enumerate(artifacts):
        label = f"artifacts[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"ERROR: {label} must be an object.")
            continue
        art_id = str(entry.get("id", "")).strip()
        if not art_id:
            errors.append(f"ERROR: {label} missing non-empty 'id'.")
        elif art_id in seen_ids:
            errors.append(f"ERROR: {label} duplicate artifact id {art_id!r}.")
        else:
            seen_ids.add(art_id)
            label = art_id

        rel_path = str(entry.get("path", "")).strip()
        digest = str(entry.get("sha256", "")).strip().lower()
        fmt = str(entry.get("format", "")).strip().lower()
        status = str(entry.get("status", "")).strip().lower()
        lic = str(entry.get("license", "")).strip()

        if not rel_path:
            errors.append(f"ERROR: {label} missing 'path'.")
            continue
        if Path(rel_path).suffix.lower() in BANNED_EXTS:
            errors.append(f"ERROR: {label} references banned unsafe extension: {rel_path}")
        if not lic:
            errors.append(f"ERROR: {label} missing 'license'.")
        if not HEX64_RE.match(digest):
            errors.append(f"ERROR: {label} invalid sha256 digest: {digest!r}")
            continue

        is_pending = (digest == ZERO64) or (status == "pending_download")
        if is_pending:
            if not allow_pending:
                errors.append(
                    f"ERROR: {label} has pending placeholder hash/status ({status!r}); "
                    "pass --allow-pending during Phase 0 pre-download."
                )
            else:
                pending_count += 1
            continue

        if verify_files:
            file_path = repo_root / rel_path
            if not file_path.is_file():
                errors.append(f"ERROR: {label} missing artifact on disk: {rel_path}")
                continue
            actual = sha256_file(file_path).lower()
            if actual != digest:
                errors.append(
                    f"ERROR: {label} SHA-256 mismatch for {rel_path}: expected {digest}, got {actual}"
                )
                continue
            errors.extend(check_magic(label, fmt, file_path))
        verified_count += 1

    if errors:
        for err in errors:
            sys.stderr.write(f"{err}\n")
        sys.stderr.write(f"FAIL: {len(errors)} models.lock.json validation error(s).\n")
        return 1

    print(
        f"PASS: {lock_path.name} validated ({len(artifacts)} entries: "
        f"{verified_count} pinned, {pending_count} pending)."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, default=Path("models.lock.json"))
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--allow-pending", action="store_true")
    parser.add_argument("--no-verify-files", action="store_true")
    args = parser.parse_args()
    return validate_lock(
        args.lock,
        args.repo_root.resolve(),
        allow_pending=args.allow_pending,
        verify_files=not args.no_verify_files,
    )


if __name__ == "__main__":
    raise SystemExit(main())
