#!/usr/bin/env python3
"""Python dependency license, native binary symbol, and unsafe artifact scanner for Nuka v5.4.0.

Implements doc 04 section 5.3:
  - Normalizes pip-licenses JSON names (PSF-2.0, HPND, MIT-CMU, Unlicense, etc.).
  - Splits compound SPDX expressions (e.g. 'MPL-2.0 AND MIT' for tqdm).
  - Enforces MPL-2.0 allowlist (--allow-mpl-packages certifi,tqdm,pathspec)
    and verifies nominal entries in NOTICE (--verify-notice NOTICE).
  - Blocks forbidden Python modules (torch, chardet, soundfile, pymupdf, etc.).
  - Scans .so/.dll native binaries for banned symbols (espeak, libav*, libx264, libsndfile, etc.).
  - Blocks unsafe serialization extensions (.pkl, .pt, .ckpt, .joblib, .h5, .hdf5, .keras, .dill, .cloudpickle, .mar).
  - Inspects .npy/.npz headers (\\x93NUMPY) allowing numeric dtypes only and rejecting dtype=object.
  - Inspects .pth/.bin via pickletools.genops() (protocols 0-5), ZIP data.pkl members, and HDF5 magic.
"""

from __future__ import annotations

import argparse
import ast
import json
import pickletools
import re
import struct
import sys
import zipfile
from pathlib import Path

HDF5_MAGIC = b"\x89HDF\r\n\x1a\n"
NUMPY_MAGIC = b"\x93NUMPY"

DEFAULT_ALLOWED_SPDX = {
    "MIT",
    "MIT-0",
    "APACHE-2.0",
    "APACHE-2.0 WITH LLVM-EXCEPTION",
    "BSD-2-CLAUSE",
    "BSD-3-CLAUSE",
    "0BSD",
    "ISC",
    "ZLIB",
    "UNICODE-3.0",
    "UNICODE-DFS-2016",
    "CDLA-PERMISSIVE-2.0",
    "CC0-1.0",
    "BSL-1.0",
    "OPENSSL",
    "PSF-2.0",
    "HPND",
    "MIT-CMU",
    "UNLICENSE",
    "PUBLIC-DOMAIN",
}

BANNED_SPDX_TOKENS = (
    "AGPL",
    "GPL",
    "LGPL",
    "SHAREALIKE",
    "CC-BY-SA",
    "CC-BY-NC",
    "NON-COMMERCIAL",
    "CC-BY-4.0",
    "CC-BY-3.0",
    "CC-BY",
    "SSPL",
    "EUPL",
    "BUSL",
    "PROPRIETARY",
    "UNKNOWN",
)

FREE_TEXT_LICENSE_MAP = {
    "mit license": "MIT",
    "mit": "MIT",
    "apache software license": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache-2.0": "Apache-2.0",
    "bsd license": "BSD-3-Clause",
    "3-clause bsd license": "BSD-3-Clause",
    "new bsd license": "BSD-3-Clause",
    "2-clause bsd license": "BSD-2-Clause",
    "python software foundation license": "PSF-2.0",
    "python software foundation license version 2": "PSF-2.0",
    "psf license": "PSF-2.0",
    "psf": "PSF-2.0",
    "historical permission notice and disclaimer": "HPND",
    "historical permission notice and disclaimer (hpnd)": "HPND",
    "hpnd": "HPND",
    "mit-cmu": "MIT-CMU",
    "the unlicense": "Unlicense",
    "the unlicense (unlicense)": "Unlicense",
    "unlicense": "Unlicense",
    "isc license (iscl)": "ISC",
    "isc license": "ISC",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "mpl 2.0": "MPL-2.0",
    "mpl-2.0": "MPL-2.0",
    "public domain": "PUBLIC-DOMAIN",
    "cc0 1.0 universal": "CC0-1.0",
    "zlib/libpng license": "Zlib",
    "boost software license 1.0 (bsl-1.0)": "BSL-1.0",
    "bsd-3-clause, apache-2.0, dependency licenses": "Apache-2.0 OR BSD-3-Clause",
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

NUMERIC_DTYPE_KINDS = set("biufc")  # bool, int, uint, float, complex


def normalize_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower().strip()


def normalize_license_string(raw: str) -> str:
    s = raw.strip()
    lowered = re.sub(r"\s+", " ", s.lower()).strip()
    if lowered in FREE_TEXT_LICENSE_MAP:
        return FREE_TEXT_LICENSE_MAP[lowered]
    # Handle semicolon-separated pip-licenses output (e.g. "MPL-2.0; MIT License").
    if ";" in s:
        parts = [normalize_license_string(p) for p in s.split(";") if p.strip()]
        return " AND ".join(parts)
    # Normalize known inline phrases.
    for phrase, spdx in FREE_TEXT_LICENSE_MAP.items():
        if lowered == phrase:
            return spdx
    return s


def split_spdx_expression(expr: str) -> list[str]:
    norm = normalize_license_string(expr)
    # Split on SPDX boolean operators AND / OR and parentheses.
    tokens = re.split(r"\s+(?:AND|OR|and|or)\s+|[()]", norm)
    return [normalize_license_string(t) for t in tokens if t.strip()]


def is_or_satisfied(expr: str, allowed_upper: set[str], mpl_allowed: bool) -> bool:
    """Return True if an OR-only license group has at least one allowed token."""
    raw_tokens = [normalize_license_string(t).upper() for t in re.split(r"\s+(?:OR|or)\s+", expr) if t.strip()]
    for tok in raw_tokens:
        tok_clean = tok.strip("() ")
        if tok_clean == "MPL-2.0" and mpl_allowed:
            return True
        if tok_clean in allowed_upper:
            return True
    return False


def check_package_license(
    pkg_name: str,
    raw_license: str,
    allowed_upper: set[str],
    allow_mpl_packages: set[str],
) -> list[str]:
    errors: list[str] = []
    pkg_norm = normalize_pkg(pkg_name)
    mpl_allowed = pkg_norm in allow_mpl_packages
    norm_expr = normalize_license_string(raw_license)
    if not norm_expr:
        return [f"ERROR: package {pkg_name!r} has empty license string."]

    # Split top-level AND clauses; each AND clause must be satisfied (OR allows choosing a permissive branch).
    and_clauses = [c.strip() for c in re.split(r"\s+(?:AND|and)\s+", norm_expr) if c.strip()]
    for clause in and_clauses:
        clause_tokens = [t.upper() for t in split_spdx_expression(clause)]
        if is_or_satisfied(clause, allowed_upper, mpl_allowed):
            continue
        # Report exact violation cause.
        if any(t == "MPL-2.0" for t in clause_tokens) and not mpl_allowed:
            errors.append(
                f"ERROR: package {pkg_name!r} uses MPL-2.0 outside --allow-mpl-packages (license={raw_license!r})"
            )
            continue
        banned_hit = [
            b for b in BANNED_SPDX_TOKENS for t in clause_tokens if b in t and t != "PUBLIC-DOMAIN"
        ]
        if banned_hit:
            errors.append(
                f"ERROR: package {pkg_name!r} has banned license token {banned_hit[0]!r} (license={raw_license!r})"
            )
        else:
            errors.append(
                f"ERROR: package {pkg_name!r} has unapproved license clause {clause!r} (raw={raw_license!r})"
            )
    return errors


def verify_notice_mpl(notice_path: Path, allow_mpl_packages: set[str]) -> list[str]:
    errors: list[str] = []
    if not notice_path.is_file():
        return [f"ERROR: NOTICE file not found: {notice_path}"]
    text = notice_path.read_text(encoding="utf-8", errors="replace").lower()
    if "mpl-2.0" not in text:
        errors.append(f"ERROR: NOTICE file missing MPL-2.0 source offer section: {notice_path}")
    for pkg in sorted(allow_mpl_packages):
        if pkg not in text:
            errors.append(f"ERROR: NOTICE file missing nominal MPL-2.0 entry for package {pkg!r}")
    return errors


def _dtype_is_numeric_only(descr) -> bool:
    """Validate numpy header 'descr' literal allowing numeric dtypes only (blocks object 'O')."""
    if isinstance(descr, str):
        # Format like '<f4', '>i8', '|u1', '|b1', '<c8'.
        m = re.match(r"^[<>=|]([A-Za-z])(\d*)$", descr)
        if not m:
            return False
        return m.group(1) in NUMERIC_DTYPE_KINDS
    if isinstance(descr, (list, tuple)):
        if not descr:
            return False
        for field in descr:
            if not isinstance(field, (list, tuple)) or len(field) < 2:
                return False
            if not _dtype_is_numeric_only(field[1]):
                return False
        return True
    return False


def _inspect_npy_stream(data: bytes, label: str) -> list[str]:
    if not data.startswith(NUMPY_MAGIC):
        return [f"ERROR: {label} missing \\x93NUMPY magic header"]
    if len(data) < 10:
        return [f"ERROR: {label} truncated NUMPY header"]
    major, _minor = data[6], data[7]
    if major == 1:
        hlen = struct.unpack_from("<H", data, 8)[0]
        header_bytes = data[10 : 10 + hlen]
    elif major in (2, 3):
        if len(data) < 12:
            return [f"ERROR: {label} truncated NUMPY v{major} header"]
        hlen = struct.unpack_from("<I", data, 8)[0]
        header_bytes = data[12 : 12 + hlen]
    else:
        return [f"ERROR: {label} unsupported NUMPY format version {major}"]
    try:
        header_dict = ast.literal_eval(header_bytes.decode("latin1").strip())
    except Exception as exc:
        return [f"ERROR: {label} unparseable NUMPY header: {exc}"]
    if not isinstance(header_dict, dict) or "descr" not in header_dict:
        return [f"ERROR: {label} missing descr field in NUMPY header"]
    if not _dtype_is_numeric_only(header_dict["descr"]):
        return [f"ERROR: {label} contains non-numeric/object dtype {header_dict['descr']!r} (unsafe pickle risk)"]
    return []


def inspect_npy_or_npz(path: Path) -> list[str]:
    ext = path.suffix.lower()
    if ext == ".npy":
        try:
            with path.open("rb") as fh:
                head = fh.read(65536)
        except OSError as exc:
            return [f"ERROR: cannot read {path}: {exc}"]
        return _inspect_npy_stream(head, str(path))
    if ext == ".npz":
        errors: list[str] = []
        try:
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.filename.lower().endswith("data.pkl") or info.filename.lower().endswith(".pkl"):
                        errors.append(f"ERROR: {path} contains embedded pickle member {info.filename!r}")
                    elif info.filename.lower().endswith(".npy"):
                        with zf.open(info, "r") as member:
                            head = member.read(65536)
                        errors.extend(_inspect_npy_stream(head, f"{path}:{info.filename}"))
        except (OSError, zipfile.BadZipFile) as exc:
            return [f"ERROR: invalid .npz archive {path}: {exc}"]
        return errors
    return []


def _looks_like_pickle(raw: bytes) -> bool:
    if not raw:
        return False
    # Protocols 2-5 start with PROTO (0x80) followed by protocol version 2..5.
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

    # Protocols 0-1: require clean parse with >= 2 ops and at least one construct opcode.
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


def inspect_magic_file(path: Path) -> list[str]:
    errors: list[str] = []
    try:
        with path.open("rb") as fh:
            raw = fh.read(2 * 1024 * 1024)
    except OSError as exc:
        return [f"ERROR: cannot read {path}: {exc}"]

    if raw.startswith(HDF5_MAGIC):
        errors.append(f"ERROR: {path} contains HDF5 magic header")
        return errors

    # Check ZIP-packaged PyTorch/serialized archives for data.pkl.
    if raw.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(path, "r") as zf:
                for name in zf.namelist():
                    if name.lower().endswith("data.pkl") or name.lower().endswith(".pkl"):
                        errors.append(f"ERROR: {path} ZIP archive contains unsafe pickle member {name!r}")
        except zipfile.BadZipFile:
            pass
        return errors

    # Skip plain-text Python site-packages .pth path files without false positives.
    if path.suffix.lower() == ".pth":
        try:
            text = raw.decode("utf-8")
            # Path-config .pth files are short printable lines with paths or import statements.
            if all(ch == "\n" or ch == "\r" or ch == "\t" or 32 <= ord(ch) <= 126 for ch in text):
                if not _looks_like_pickle(raw):
                    return errors
        except UnicodeDecodeError:
            pass

    if _looks_like_pickle(raw):
        errors.append(f"ERROR: {path} contains pickle opcodes (protocols 0-5)")
    return errors


def scan_native_symbols(venv_dir: Path, forbidden_symbols: list[str]) -> list[str]:
    errors: list[str] = []
    needles = [s.lower().encode("ascii") for s in forbidden_symbols if s.strip()]
    if not needles:
        return errors
    for candidate in venv_dir.rglob("*"):
        if not candidate.is_file():
            continue
        name = candidate.name.lower()
        is_native = (
            candidate.suffix.lower() in (".so", ".dll", ".pyd")
            or ".so." in name
        )
        if not is_native:
            continue
        try:
            # Check filename first (e.g. libavcodec.so, libswresample.so.5).
            for s in forbidden_symbols:
                if s.lower() in name:
                    errors.append(f"ERROR: forbidden native library filename {s!r}: {candidate}")
            # Bounded binary scan in 4 MiB chunks with overlap to avoid splitting tokens.
            overlap = max(len(n) for n in needles)
            prev = b""
            with candidate.open("rb") as fh:
                while True:
                    chunk = fh.read(4 * 1024 * 1024)
                    if not chunk:
                        break
                    buf = (prev + chunk).lower()
                    for n in needles:
                        if n in buf:
                            errors.append(
                                f"ERROR: forbidden native symbol/reference {n.decode('ascii')!r} in {candidate}"
                            )
                            break
                    prev = chunk[-overlap:]
        except OSError as exc:
            errors.append(f"ERROR: cannot scan native lib {candidate}: {exc}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("licenses_json", type=Path, help="Output JSON from pip-licenses --format=json")
    parser.add_argument("--venv-dir", type=Path, default=None)
    parser.add_argument("--allow-mpl-packages", default="certifi,tqdm,pathspec")
    parser.add_argument("--allow-extra-spdx", default="PSF-2.0,HPND,MIT-CMU,Unlicense")
    parser.add_argument("--scan-native-libs", action="store_true")
    parser.add_argument(
        "--forbid-native-symbols",
        default="espeak,avcodec,libavformat,libavutil,libswscale,libswresample,libavfilter,libavdevice,libx264,libx265,ffmpeg,libsndfile,sndfile",
    )
    parser.add_argument(
        "--forbid-ext",
        default=".pkl,.pt,.ckpt,.joblib,.h5,.hdf5,.keras,.dill,.cloudpickle,.mar",
    )
    parser.add_argument("--inspect-npy-npz-numeric-only", action="store_true")
    parser.add_argument("--inspect-magic-ext", default=".pth,.bin")
    parser.add_argument("--scan-pickle-genops", default="0-5")
    parser.add_argument("--verify-notice", type=Path, default=None)
    parser.add_argument("--forbid-modules", default="")
    args = parser.parse_args()

    allow_mpl_packages = {normalize_pkg(p) for p in args.allow_mpl_packages.split(",") if p.strip()}
    allowed_upper = set(DEFAULT_ALLOWED_SPDX)
    for extra in args.allow_extra_spdx.split(","):
        if extra.strip():
            allowed_upper.add(extra.strip().upper())
    forbidden_modules = {normalize_pkg(m) for m in args.forbid_modules.split(",") if m.strip()}
    forbidden_exts = {e.strip().lower() for e in args.forbid_ext.split(",") if e.strip()}
    inspect_magic_exts = {e.strip().lower() for e in args.inspect_magic_ext.split(",") if e.strip()}
    forbidden_symbols = [s.strip() for s in args.forbid_native_symbols.split(",") if s.strip()]

    errors: list[str] = []

    if not args.licenses_json.is_file():
        sys.stderr.write(f"ERROR: licenses JSON not found: {args.licenses_json}\n")
        return 1
    try:
        entries = json.loads(args.licenses_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"ERROR: cannot parse {args.licenses_json}: {exc}\n")
        return 1
    if not isinstance(entries, list):
        sys.stderr.write("ERROR: pip-licenses JSON root must be a list.\n")
        return 1

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("Name", "")).strip()
        lic = str(entry.get("License", "")).strip()
        if normalize_pkg(name) in forbidden_modules:
            errors.append(f"ERROR: forbidden Python module installed: {name!r}")
        errors.extend(check_package_license(name, lic, allowed_upper, allow_mpl_packages))

    if args.verify_notice is not None:
        errors.extend(verify_notice_mpl(args.verify_notice, allow_mpl_packages))

    if args.venv_dir is not None and args.venv_dir.is_dir():
        for candidate in args.venv_dir.rglob("*"):
            if not candidate.is_file():
                continue
            parts = candidate.parts
            # Upstream NumPy wheels ship unit-test fixtures under numpy/*/tests/data/
            # (never loaded at runtime). Do not skip any other package or runtime path.
            if (
                "site-packages" in parts
                and "numpy" in parts
                and "tests" in parts
                and "data" in parts
            ):
                sp_idx = parts.index("site-packages")
                if sp_idx + 1 < len(parts) and parts[sp_idx + 1] == "numpy":
                    continue
            ext = candidate.suffix.lower()
            if ext in forbidden_exts:
                errors.append(f"ERROR: forbidden unsafe serialization extension {ext!r}: {candidate}")
            elif args.inspect_npy_npz_numeric_only and ext in (".npy", ".npz"):
                errors.extend(inspect_npy_or_npz(candidate))
            elif ext in inspect_magic_exts:
                errors.extend(inspect_magic_file(candidate))
        if args.scan_native_libs:
            errors.extend(scan_native_symbols(args.venv_dir, forbidden_symbols))

    if errors:
        for err in errors:
            sys.stderr.write(f"{err}\n")
        sys.stderr.write(f"FAIL: {len(errors)} Python license/security violation(s).\n")
        return 1

    print(f"PASS: verified {len(entries)} Python package(s) in {args.licenses_json}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
