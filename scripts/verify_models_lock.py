#!/usr/bin/env python3
"""Validate models.lock.json schema, SHA-256 digests, and binary magic headers.

Supports --allow-pending for Phase 0 pre-download state (all-zero sha256 placeholders
with status="pending_download"). Without --allow-pending, placeholders fail closed.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import pickletools
import re
import stat
import sys
from pathlib import Path

HDF5_MAGIC = b"\x89HDF\r\n\x1a\n"
GGML_MAGICS = (b"lmgg", b"ggml", b"ggjt", b"ggmf", b"ggla")
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ZERO64 = "0" * 64

FORBIDDEN_HYGIENE_CODEPOINTS = {
    0x2014: "U+2014 (em-dash)",
    0x2013: "U+2013 (en-dash)",
    0x2713: "U+2713 (check mark)",
}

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


def _looks_like_pickle_bytes(raw: bytes) -> bool:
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


def _validate_rel_path_no_symlink(label: str, repo_root: Path, rel_path: str) -> tuple[Path | None, list[str]]:
    rel = Path(rel_path)
    if rel.is_absolute():
        return None, [f"ERROR: {label} absolute path is forbidden: {rel_path}"]
    if ".." in rel.parts:
        return None, [f"ERROR: {label} path traversal is forbidden: {rel_path}"]
    cur = repo_root
    for part in rel.parts:
        if part in ("", "."):
            continue
        cur = cur / part
        if cur.is_symlink():
            return None, [f"ERROR: {label} symlink is forbidden: {rel_path}"]
    try:
        resolved = cur.resolve(strict=True)
    except OSError as exc:
        return None, [f"ERROR: {label} missing or unreadable artifact: {rel_path} ({exc})"]
    if not resolved.is_relative_to(repo_root.resolve()):
        return None, [f"ERROR: {label} path escapes repo_root: {rel_path}"]
    return resolved, []


def _check_text_hygiene(label: str, file_path: Path, raw_bytes: bytes, fmt: str) -> list[str]:
    errors: list[str] = []
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [f"ERROR: {label} invalid UTF-8 {fmt} template: {exc}"]
    if fmt == "prompt":
        if not text.strip():
            errors.append(f"ERROR: {label} prompt template is empty: {file_path}")
        for lineno, line in enumerate(text.splitlines(), start=1):
            for ch in line:
                cp = ord(ch)
                if cp in FORBIDDEN_HYGIENE_CODEPOINTS:
                    errors.append(
                        f"ERROR: {label} line {lineno} contains forbidden {FORBIDDEN_HYGIENE_CODEPOINTS[cp]}: {file_path}"
                    )
                    break
                if any(lo <= cp <= hi for lo, hi in EMOJI_RANGES):
                    errors.append(
                        f"ERROR: {label} line {lineno} contains forbidden emoji/pictograph U+{cp:04X}: {file_path}"
                    )
                    break
    return errors


def check_magic_bytes(label: str, fmt: str, file_path: Path, head_buf: bytes, size: int) -> list[str]:
    errors: list[str] = []
    if size == 0:
        return [f"ERROR: {label} empty file: {file_path}"]
    head16 = head_buf[:16]
    if head16.startswith(HDF5_MAGIC):
        return [f"ERROR: {label} contains HDF5 magic header: {file_path}"]

    ext = file_path.suffix.lower()
    if fmt == "gguf" or ext == ".gguf":
        if not head16.startswith(b"GGUF"):
            errors.append(f"ERROR: {label} missing GGUF magic header: {file_path}")
    elif fmt == "ggml-bin":
        if head16[:4] not in GGML_MAGICS and not head16.startswith(b"GGUF"):
            errors.append(f"ERROR: {label} unexpected GGML magic header {head16[:4]!r}: {file_path}")
    elif fmt == "onnx" or ext == ".onnx":
        if _looks_like_pickle_bytes(head_buf):
            errors.append(f"ERROR: {label} ONNX file contains pickle opcodes: {file_path}")
    elif fmt == "voices-bin" or file_path.name.lower() == "voices-v1.0.bin":
        if _looks_like_pickle_bytes(head_buf):
            errors.append(f"ERROR: {label} voices binary contains pickle opcodes: {file_path}")
    elif fmt == "jinja" or ext == ".jinja" or fmt == "prompt":
        errors.extend(_check_text_hygiene(label, file_path, head_buf, fmt or "jinja"))
    return errors


def verify_single_open(label: str, fmt: str, file_path: Path, expected_digest: str) -> list[str]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(file_path, flags)
    except OSError as exc:
        return [f"ERROR: {label} cannot safely open {file_path}: {exc}"]
    try:
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                return [f"ERROR: {label} artifact is not a regular file: {file_path}"]
            digest = hashlib.sha256()
            head_chunks: list[bytes] = []
            head_len = 0
            max_head = 2 * 1024 * 1024
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
                if head_len < max_head:
                    take = chunk[: max_head - head_len]
                    head_chunks.append(take)
                    head_len += len(take)
            actual = digest.hexdigest().lower()
            if not hmac.compare_digest(actual, expected_digest):
                return [
                    f"ERROR: {label} SHA-256 mismatch for {file_path}: "
                    f"expected {expected_digest}, got {actual}"
                ]
            return check_magic_bytes(label, fmt, file_path, b"".join(head_chunks), st.st_size)
    except OSError as exc:
        return [f"ERROR: {label} unreadable {file_path}: {exc}"]


def validate_lock(
    lock_path: Path,
    repo_root: Path,
    allow_pending: bool,
    verify_files: bool,
    only_format: str | None = None,
) -> int:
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

    fmt_filter = only_format.strip().lower() if only_format else None
    errors: list[str] = []
    seen_ids: set[str] = set()
    pending_count = 0
    verified_count = 0
    matched_count = 0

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

        fmt = str(entry.get("format", "")).strip().lower()
        if fmt_filter is not None and fmt != fmt_filter:
            continue
        matched_count += 1

        rel_path = str(entry.get("path", "")).strip()
        digest = str(entry.get("sha256", "")).strip().lower()
        status = str(entry.get("status", "")).strip().lower()
        lic = str(entry.get("license", "")).strip()

        if not rel_path:
            errors.append(f"ERROR: {label} missing 'path'.")
            continue
        if Path(rel_path).suffix.lower() in BANNED_EXTS or (fmt and f".{fmt}" in BANNED_EXTS):
            errors.append(f"ERROR: {label} references banned unsafe extension/format: {rel_path}")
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
            file_path, path_errs = _validate_rel_path_no_symlink(label, repo_root, rel_path)
            if path_errs or file_path is None:
                errors.extend(path_errs)
                continue
            verify_errs = verify_single_open(label, fmt, file_path, digest)
            if verify_errs:
                errors.extend(verify_errs)
                continue
        verified_count += 1

    if fmt_filter is not None and matched_count == 0:
        sys.stderr.write(f"FAIL: no entries matched --only-format {fmt_filter!r}.\n")
        return 1

    if errors:
        for err in errors:
            sys.stderr.write(f"{err}\n")
        sys.stderr.write(f"FAIL: {len(errors)} models.lock.json validation error(s).\n")
        return 1

    scope = f"format={fmt_filter}" if fmt_filter is not None else f"{len(artifacts)} entries"
    print(
        f"PASS: {lock_path.name} validated ({scope}: "
        f"{verified_count} pinned, {pending_count} pending)."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, default=Path("models.lock.json"))
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--allow-pending", action="store_true")
    parser.add_argument("--no-verify-files", action="store_true")
    parser.add_argument("--only-format", type=str, default=None)
    args = parser.parse_args()
    return validate_lock(
        args.lock,
        args.repo_root.resolve(),
        allow_pending=args.allow_pending,
        verify_files=not args.no_verify_files,
        only_format=args.only_format,
    )


if __name__ == "__main__":
    raise SystemExit(main())
