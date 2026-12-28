#!/usr/bin/env python3
"""Nuka Operational Memory & Multi-Agent State Engine.

Stdlib-only local state store under <repo_root>/.agents/state/:
- state.json: current phase, active sessions, claims, blockers, overlaps, handoffs
- events.jsonl: bounded append-only log of sanitized state mutations (last 200)
- STATUS.md: auto-rendered ASCII summary (<= 120 lines)
- .state.lock: cross-platform exclusive advisory lock

Zero databases, zero third-party dependencies, zero forbidden Unicode,
and mandatory secret/PII redaction on every persisted or rendered string.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

SCHEMA_VERSION = 1
STATE_REL_DIR = Path(".agents") / "state"
LOCK_TIMEOUT_SECONDS = 2.0
MAX_EVENTS_LINES = 200
MAX_TOUCHED_FILES = 20
MAX_OVERLAPS = 10
MAX_HANDOFFS = 15
MAX_RESOLVED_BLOCKERS = 25
MAX_STATUS_LINES = 120
DEFAULT_CLAIM_TTL_MINUTES = 45
DEFAULT_BRIEFING_MAX_CHARS = 2200
READ_ONLY_SESSION_PRUNE_SECONDS = 10 * 60
IDLE_SESSION_PRUNE_SECONDS = 30 * 60
STALE_ACTIVE_SESSION_SECONDS = 30 * 60
REMOVE_STALE_SESSION_SECONDS = 120 * 60

VALID_SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {name: idx for idx, name in enumerate(VALID_SEVERITIES)}
VALID_GATES = ("G0", "G1", "G2", "G3", "G4", "G5")

# Per-path in-process lock to avoid noisy retry churn across threads on Windows
# while OS-level file locking coordinates separate processes.
_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, threading.RLock] = {}

# Secret, PII, and hygiene sanitization patterns.
_RE_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL | re.IGNORECASE,
)
_RE_PEM_HEADER = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)
_RE_PASETO = re.compile(r"\bv4\.(?:local|secret|public)\.[A-Za-z0-9_.\-+/=]{32,}")
_RE_GEMINI_KEY = re.compile(r"AIza[0-9A-Za-z_\-]{35}")
_RE_GEMINI_ENV = re.compile(
    r"\bGEMINI_API_KEY\s*[:=]\s*[\"']?[^\s\"';,]+[\"']?",
    re.IGNORECASE,
)
_RE_BEARER = re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/=]{20,}", re.IGNORECASE)
_RE_GH_TOKEN = re.compile(r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b")
_RE_PERSONAL_EMAIL = re.compile(
    r"\b[A-Za-z0-9._%+\-]+@(?:gmail|hotmail|outlook|live|yahoo|icloud|protonmail)\.[A-Za-z0-9.\-]+\b",
    re.IGNORECASE,
)
_RE_RFC1918_IP = re.compile(
    r"\b(?:"
    r"10\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"|172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"|192\.168\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r")\b"
)
_RE_FORBIDDEN_SYMBOLS = re.compile(
    "["
    "\u2713"
    "\u200d"
    "\u20e3"
    "\ufe0e\ufe0f"
    "\u2300-\u23ff"
    "\u2600-\u27bf"
    "\u2b00-\u2bff"
    "\U0001f000-\U0001faff"
    "\U0001fc00-\U0001ffff"
    "]+"
)
_RE_WHITESPACE = re.compile(r"\s+")


def default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def state_dir_for(repo_root: Path | str) -> Path:
    return Path(repo_root) / STATE_REL_DIR


def _state_paths(repo_root: Path | str) -> dict[str, Path]:
    sdir = state_dir_for(repo_root)
    return {
        "dir": sdir,
        "state": sdir / "state.json",
        "events": sdir / "events.jsonl",
        "status": sdir / "STATUS.md",
        "lock": sdir / ".state.lock",
    }


def _resolve_now(
    now_dt: datetime | None = None,
    now_iso: str | None = None,
) -> datetime:
    if now_dt is not None:
        if now_dt.tzinfo is None:
            return now_dt.replace(tzinfo=timezone.utc)
        return now_dt.astimezone(timezone.utc)
    if now_iso:
        return parse_iso(now_iso)
    return datetime.now(timezone.utc)


def format_iso(dt: datetime) -> str:
    utc_dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(value: str | None) -> datetime:
    if not value or not isinstance(value, str):
        return datetime.fromtimestamp(0, tz=timezone.utc)
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return datetime.fromtimestamp(0, tz=timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def sanitize_text(text: Any, max_len: int = 240) -> str:
    """Redact secrets, PII, and forbidden Unicode; collapse newlines and truncate."""
    if text is None:
        return ""
    s = str(text)
    s = _RE_PEM_BLOCK.sub("[REDACTED_KEY]", s)
    s = _RE_PEM_HEADER.sub("[REDACTED_KEY]", s)
    s = _RE_PASETO.sub("[REDACTED_PASETO]", s)
    s = _RE_GEMINI_ENV.sub("[REDACTED_TOKEN]", s)
    s = _RE_GEMINI_KEY.sub("[REDACTED_TOKEN]", s)
    s = _RE_BEARER.sub("[REDACTED_TOKEN]", s)
    s = _RE_GH_TOKEN.sub("[REDACTED_TOKEN]", s)
    s = _RE_PERSONAL_EMAIL.sub("[REDACTED_EMAIL]", s)
    s = _RE_RFC1918_IP.sub("[REDACTED_IP]", s)
    s = s.replace("\u2014", "-").replace("\u2013", "-")
    s = _RE_FORBIDDEN_SYMBOLS.sub("", s)
    s = _RE_WHITESPACE.sub(" ", s).strip()
    if max_len > 0 and len(s) > max_len:
        if max_len > 3:
            return s[: max_len - 3].rstrip() + "..."
        return s[:max_len]
    return s


def _normalize_rel_path(rel_path: str) -> str:
    norm = rel_path.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def is_state_path(rel_path: str) -> bool:
    norm = _normalize_rel_path(rel_path).lower()
    return norm == ".agents/state" or norm.startswith(".agents/state/")


def infer_scope(rel_path: str) -> str | None:
    """Map a workspace-relative path to its logical scope, ignoring .agents/state/."""
    norm = _normalize_rel_path(rel_path)
    if not norm or is_state_path(norm):
        return None
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return None
    first = parts[0]
    if first in ("core", "packs", "bins", "workers"):
        if len(parts) >= 2:
            return f"{first}/{parts[1]}"
        return first
    if first == "client_flutter":
        if len(parts) >= 4 and parts[1] == "lib" and parts[2] == "features":
            return f"client_flutter/{parts[3]}"
        return "client_flutter/core"
    if first == "docs" and len(parts) >= 2 and parts[1] == "codebase":
        return "docs/codebase"
    if first == ".agents":
        return ".agents"
    return first


def scopes_overlap(scope_a: str, scope_b: str) -> bool:
    a = _normalize_rel_path(scope_a).rstrip("/")
    b = _normalize_rel_path(scope_b).rstrip("/")
    if not a or not b:
        return False
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def _get_thread_lock(lock_path: Path) -> threading.RLock:
    key = str(lock_path.resolve())
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _THREAD_LOCKS[key] = lock
        return lock


@contextlib.contextmanager
def file_lock(lock_path: Path, timeout: float = LOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    """Acquire a cross-platform exclusive lock on lock_path."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout
    tlock = _get_thread_lock(lock_path)

    acquired_tlock = False
    remaining = max(0.01, deadline - time.monotonic())
    if not tlock.acquire(timeout=remaining):
        raise TimeoutError(f"Timed out acquiring thread lock for {lock_path}")
    acquired_tlock = True

    fd: int | None = None
    locked_os = False
    try:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR)
        if os.name == "nt":
            import msvcrt

            while True:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    locked_os = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out acquiring file lock for {lock_path}")
                    time.sleep(0.02)
        else:
            import fcntl

            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked_os = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out acquiring file lock for {lock_path}")
                    time.sleep(0.02)
        yield
    finally:
        if fd is not None:
            if locked_os:
                try:
                    if os.name == "nt":
                        import msvcrt

                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(fd)
            except OSError:
                pass
        if acquired_tlock:
            tlock.release()


def _atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(target.parent),
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp_path = tmp.name
            tmp.write(content)
            tmp.flush()
            try:
                os.fsync(tmp.fileno())
            except OSError:
                pass

        last_err: OSError | None = None
        for attempt in range(5):
            try:
                os.replace(tmp_path, str(target))
                tmp_path = None
                return
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.01 * (attempt + 1))
        if last_err is not None:
            raise last_err
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def empty_state() -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "project": {
            "phase": "F0",
            "step": "",
            "next_step": "",
            "updated_at": "",
            "last_gate5_sync": "",
        },
        "sessions": {},
        "claims": {},
        "blockers": {},
        "overlaps": [],
        "recent_handoffs": [],
    }


def _normalize_state(raw: Any) -> dict[str, Any]:
    base = empty_state()
    if not isinstance(raw, dict):
        return base
    proj = raw.get("project")
    if isinstance(proj, dict):
        for k in ("phase", "step", "next_step", "updated_at", "last_gate5_sync"):
            if k in proj and proj[k] is not None:
                base["project"][k] = str(proj[k])
    for key in ("sessions", "claims", "blockers"):
        val = raw.get(key)
        if isinstance(val, dict):
            base[key] = val
    for key in ("overlaps", "recent_handoffs"):
        val = raw.get(key)
        if isinstance(val, list):
            base[key] = val
    return base


def _load_state_unlocked(paths: dict[str, Path]) -> dict[str, Any]:
    state_file = paths["state"]
    if not state_file.exists():
        return empty_state()
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        return _normalize_state(data)
    except Exception:
        return empty_state()


def _append_events_unlocked(paths: dict[str, Path], events: list[dict[str, Any]]) -> None:
    if not events:
        return
    events_file = paths["events"]
    existing: list[str] = []
    if events_file.exists():
        try:
            existing = [
                line for line in events_file.read_text(encoding="utf-8").splitlines() if line.strip()
            ]
        except Exception:
            existing = []
    for ev in events:
        clean_ev: dict[str, Any] = {}
        for k, v in ev.items():
            if isinstance(v, list):
                clean_ev[k] = [sanitize_text(item, 120) for item in v]
            elif isinstance(v, (int, float, bool)) or v is None:
                clean_ev[k] = v
            else:
                clean_ev[k] = sanitize_text(v, 200)
        existing.append(json.dumps(clean_ev, ensure_ascii=True, separators=(",", ":")))
    trimmed = existing[-MAX_EVENTS_LINES:]
    _atomic_write_text(events_file, "\n".join(trimmed) + "\n")


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:6]}"


def _record_overlap(
    state: dict[str, Any],
    now_str: str,
    scope: str,
    owner_conv_id: str,
    other_conv_id: str,
    detail: str,
) -> dict[str, Any]:
    entry = {
        "timestamp": now_str,
        "scope": sanitize_text(scope, 80),
        "owner_conversation_id": sanitize_text(owner_conv_id, 80),
        "other_conversation_id": sanitize_text(other_conv_id, 80),
        "detail": sanitize_text(detail, 200),
    }
    overlaps: list[dict[str, Any]] = state.setdefault("overlaps", [])
    # Deduplicate identical active overlap tuples by refreshing timestamp and detail.
    for existing in overlaps:
        if (
            existing.get("scope") == entry["scope"]
            and existing.get("owner_conversation_id") == entry["owner_conversation_id"]
            and existing.get("other_conversation_id") == entry["other_conversation_id"]
        ):
            existing.update(entry)
            break
    else:
        overlaps.append(entry)
    if len(overlaps) > MAX_OVERLAPS:
        state["overlaps"] = overlaps[-MAX_OVERLAPS:]
    return entry


def prune_state(
    state: dict[str, Any],
    now_dt: datetime | None = None,
) -> list[dict[str, Any]]:
    """Expire claims past TTL and prune stale sessions and stale overlaps."""
    now = _resolve_now(now_dt=now_dt)
    now_str = format_iso(now)
    events: list[dict[str, Any]] = []

    claims: dict[str, dict[str, Any]] = state.setdefault("claims", {})
    expired_ids: list[str] = []
    for cid, claim in list(claims.items()):
        if not isinstance(claim, dict):
            expired_ids.append(cid)
            continue
        expires_at = parse_iso(claim.get("expires_at"))
        if claim.get("status") != "active" or now > expires_at:
            expired_ids.append(cid)

    for cid in expired_ids:
        claim = claims.pop(cid, None)
        if isinstance(claim, dict):
            events.append(
                {
                    "ts": now_str,
                    "type": "expire",
                    "claim_id": cid,
                    "conversation_id": claim.get("conversation_id", ""),
                    "scopes": claim.get("scopes", []),
                    "task": claim.get("task", ""),
                }
            )

    active_claim_holders = {
        c.get("conversation_id", "")
        for c in claims.values()
        if isinstance(c, dict) and c.get("status") == "active"
    }

    sessions: dict[str, dict[str, Any]] = state.setdefault("sessions", {})
    for sid, sess in list(sessions.items()):
        if not isinstance(sess, dict):
            sessions.pop(sid, None)
            continue
        if sid in active_claim_holders:
            continue
        last_seen = parse_iso(sess.get("last_seen_at") or sess.get("started_at"))
        idle_secs = (now - last_seen).total_seconds()
        has_edits = bool(sess.get("has_edits"))
        status = str(sess.get("status") or "active")

        if not has_edits and idle_secs > READ_ONLY_SESSION_PRUNE_SECONDS:
            sessions.pop(sid, None)
        elif status in ("idle", "awaiting_user") and idle_secs > IDLE_SESSION_PRUNE_SECONDS:
            sessions.pop(sid, None)
        elif idle_secs > REMOVE_STALE_SESSION_SECONDS:
            sessions.pop(sid, None)
        elif idle_secs > STALE_ACTIVE_SESSION_SECONDS and status == "active":
            sess["status"] = "stale"

    # Keep only overlaps where the owner still holds an active claim on that scope
    # and the other session still exists (or holds an active claim).
    live_ids = active_claim_holders | set(sessions.keys())
    valid_overlaps: list[dict[str, Any]] = []
    for ov in state.get("overlaps", []):
        if not isinstance(ov, dict):
            continue
        owner_id = str(ov.get("owner_conversation_id") or "")
        other_id = str(ov.get("other_conversation_id") or "")
        ov_scope = str(ov.get("scope") or "")
        if owner_id not in live_ids or other_id not in live_ids:
            continue
        owner_has_claim = any(
            c.get("conversation_id") == owner_id
            and c.get("status") == "active"
            and any(scopes_overlap(ov_scope, cs) for cs in (c.get("scopes") or []))
            for c in claims.values()
        )
        if owner_has_claim:
            valid_overlaps.append(ov)
    state["overlaps"] = valid_overlaps[-MAX_OVERLAPS:]

    # Cap resolved blockers to keep state.json strictly bounded over time.
    blockers = state.setdefault("blockers", {})
    resolved_items = [
        (bid, b)
        for bid, b in blockers.items()
        if isinstance(b, dict) and b.get("status") != "open"
    ]
    if len(resolved_items) > MAX_RESOLVED_BLOCKERS:
        resolved_items.sort(
            key=lambda item: str(item[1].get("resolved_at") or item[1].get("created_at") or ""),
            reverse=True,
        )
        for stale_bid, _ in resolved_items[MAX_RESOLVED_BLOCKERS:]:
            blockers.pop(stale_bid, None)

    return events


def read_git_branch_fast(repo_root: Path | str) -> str:
    """Fast pure-Python read of .git/HEAD branch without spawning a subprocess."""
    head_path = Path(repo_root) / ".git" / "HEAD"
    try:
        if not head_path.is_file():
            return ""
        content = head_path.read_text(encoding="utf-8", errors="replace").strip()
        if content.startswith("ref: refs/heads/"):
            return sanitize_text(content[len("ref: refs/heads/"):], 80)
        if content.startswith("ref: "):
            return sanitize_text(content[5:], 80)
        if len(content) >= 7:
            return f"detached@{content[:7]}"
    except Exception:
        return ""
    return ""


def _run_git(repo_root: Path, args: list[str], timeout: float = 2.0) -> str:
    try:
        res = subprocess.run(
            ["git", *args],
            cwd=str(repo_root),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        if res.returncode != 0:
            return ""
        return res.stdout
    except Exception:
        return ""


def get_git_snapshot(repo_root: Path | str) -> dict[str, Any]:
    """Fail-open live git snapshot (branch, short HEAD SHA, dirty file count)."""
    root = Path(repo_root)
    info: dict[str, Any] = {"branch": "", "head": "", "dirty": 0, "available": False}
    if not (root / ".git").exists():
        return info

    status_out = _run_git(root, ["status", "--porcelain=v1", "-b"])
    if status_out:
        info["available"] = True
        lines = [line for line in status_out.splitlines() if line]
        if lines and lines[0].startswith("## "):
            branch_part = lines[0][3:].strip()
            branch_part = branch_part.split("...", 1)[0].strip()
            if branch_part.startswith("No commits yet on "):
                branch_part = branch_part[len("No commits yet on "):].strip()
            info["branch"] = sanitize_text(branch_part, 80)
            info["dirty"] = max(0, len(lines) - 1)
        else:
            info["dirty"] = len(lines)

    head_out = _run_git(root, ["rev-parse", "--short", "HEAD"]).strip()
    if head_out:
        info["available"] = True
        info["head"] = sanitize_text(head_out, 20)

    if not info["branch"]:
        info["branch"] = read_git_branch_fast(root)
    return info


def read_index_summary(repo_root: Path | str) -> dict[str, str]:
    """Read Current Phase and Day-1 Spike Status summary lines from docs/codebase/INDEX.md."""
    index_path = Path(repo_root) / "docs" / "codebase" / "INDEX.md"
    result = {"phase_line": "", "spike_line": ""}
    if not index_path.is_file():
        return result
    try:
        for line in index_path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if stripped.startswith("- **Current Phase:**"):
                val = stripped[len("- **Current Phase:**"):].strip()
                result["phase_line"] = sanitize_text(val, 160)
            elif stripped.startswith("- **Day-1 Spike Status:**"):
                val = stripped[len("- **Day-1 Spike Status:**"):].strip()
                val = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", val)
                result["spike_line"] = sanitize_text(val, 180)
            if result["phase_line"] and result["spike_line"]:
                break
    except Exception:
        pass
    return result


def _short_id(conv_id: str) -> str:
    cid = sanitize_text(conv_id, 64)
    if len(cid) <= 12:
        return cid
    return cid[:8] + "..."


def _ttl_remaining_minutes(claim: dict[str, Any], now_dt: datetime) -> int:
    expires_at = parse_iso(claim.get("expires_at"))
    secs = max(0.0, (expires_at - now_dt).total_seconds())
    return int((secs + 59) // 60)


def render_status_md(
    repo_root: Path | str,
    state: dict[str, Any],
    now_dt: datetime | None = None,
    git_info: dict[str, Any] | None = None,
) -> str:
    """Render concise pure-ASCII STATUS.md (<= 120 lines)."""
    now = _resolve_now(now_dt=now_dt)
    now_str = format_iso(now)
    proj = state.get("project") or {}
    g = git_info if git_info is not None else get_git_snapshot(repo_root)

    lines: list[str] = [
        "# Nuka Operational Memory Status",
        "",
        f"- Updated: `{now_str}`",
        f"- Phase: `{sanitize_text(proj.get('phase') or 'F0', 40)}`",
    ]
    if proj.get("step"):
        lines.append(f"- Step: {sanitize_text(proj.get('step'), 140)}")
    if proj.get("next_step"):
        lines.append(f"- Next Step: {sanitize_text(proj.get('next_step'), 140)}")
    if proj.get("last_gate5_sync"):
        lines.append(f"- Last Gate 5 Sync: `{sanitize_text(proj.get('last_gate5_sync'), 80)}`")
    if g.get("available"):
        branch_str = g.get("branch") or "unknown"
        head_str = g.get("head") or ""
        dirty_val = g.get("dirty")
        if head_str and dirty_val is not None:
            lines.append(f"- Git: `{branch_str}` @ `{head_str}` ({dirty_val} dirty)")
        elif head_str:
            lines.append(f"- Git: `{branch_str}` @ `{head_str}`")
        else:
            lines.append(f"- Git: `{branch_str}`")

    lines.extend(["", "## Active Claims", ""])
    claims = sorted(
        (c for c in (state.get("claims") or {}).values() if isinstance(c, dict)),
        key=lambda c: c.get("expires_at", ""),
    )
    if claims:
        for c in claims[:12]:
            scopes = ", ".join(sanitize_text(s, 40) for s in (c.get("scopes") or []))
            ttl_m = _ttl_remaining_minutes(c, now)
            lines.append(
                f"- `{sanitize_text(c.get('id'), 24)}` [{sanitize_text(c.get('gate'), 8)}] "
                f"owner=`{_short_id(c.get('conversation_id', ''))}` scopes=`{scopes}` "
                f"ttl=`{ttl_m}m` - {sanitize_text(c.get('task'), 100)}"
            )
    else:
        lines.append("- None")

    lines.extend(["", "## Active Sessions", ""])
    sessions = sorted(
        (state.get("sessions") or {}).items(),
        key=lambda item: item[1].get("last_seen_at", ""),
        reverse=True,
    )
    if sessions:
        for sid, sess in sessions[:12]:
            scopes = ", ".join(sanitize_text(s, 40) for s in (sess.get("touched_scopes") or [])) or "none"
            edits = "yes" if sess.get("has_edits") else "no"
            lines.append(
                f"- `{_short_id(sid)}` status=`{sanitize_text(sess.get('status'), 20)}` "
                f"branch=`{sanitize_text(sess.get('branch') or '-', 40)}` edits=`{edits}` scopes=`{scopes}`"
            )
    else:
        lines.append("- None")

    overlaps = state.get("overlaps") or []
    if overlaps:
        lines.extend(["", "## Scope Overlaps", ""])
        for ov in overlaps[-10:]:
            lines.append(
                f"- `{sanitize_text(ov.get('scope'), 60)}`: "
                f"owner=`{_short_id(ov.get('owner_conversation_id', ''))}` vs "
                f"`{_short_id(ov.get('other_conversation_id', ''))}` - "
                f"{sanitize_text(ov.get('detail'), 120)}"
            )

    lines.extend(["", "## Open Blockers", ""])
    open_blockers = sorted(
        (
            b
            for b in (state.get("blockers") or {}).values()
            if isinstance(b, dict) and b.get("status") == "open"
        ),
        key=lambda b: (SEVERITY_RANK.get(str(b.get("severity")), 99), b.get("created_at", "")),
    )
    if open_blockers:
        for b in open_blockers[:12]:
            lines.append(
                f"- `{sanitize_text(b.get('id'), 24)}` [{sanitize_text(b.get('severity'), 12)}] "
                f"scope=`{sanitize_text(b.get('scope'), 50)}` - {sanitize_text(b.get('summary'), 120)}"
            )
    else:
        lines.append("- None")

    lines.extend(["", "## Recent Handoffs", ""])
    handoffs = state.get("recent_handoffs") or []
    if handoffs:
        for h in handoffs[:10]:
            lines.append(
                f"- `{sanitize_text(h.get('timestamp'), 24)}` "
                f"(`{_short_id(h.get('conversation_id', ''))}`) "
                f"{sanitize_text(h.get('task'), 80)} -> {sanitize_text(h.get('outcome'), 100)}"
            )
    else:
        lines.append("- None")

    lines.append("")
    if len(lines) > MAX_STATUS_LINES:
        lines = lines[: MAX_STATUS_LINES - 1] + ["... (truncated)"]
    return "\n".join(lines) + "\n"


def _fast_git_info(repo_root: Path | str) -> dict[str, Any]:
    branch = read_git_branch_fast(repo_root)
    return {"branch": branch, "head": "", "dirty": None, "available": bool(branch)}


def _save_state_unlocked(
    repo_root: Path | str,
    paths: dict[str, Path],
    state: dict[str, Any],
    events: list[dict[str, Any]] | None = None,
    now_dt: datetime | None = None,
    git_info: dict[str, Any] | None = None,
) -> None:
    now = _resolve_now(now_dt=now_dt)
    state["schema_version"] = SCHEMA_VERSION
    state.setdefault("project", {})["updated_at"] = format_iso(now)
    _atomic_write_text(paths["state"], json.dumps(state, indent=2, ensure_ascii=True) + "\n")
    if events:
        _append_events_unlocked(paths, events)
    effective_git = git_info if git_info is not None else _fast_git_info(repo_root)
    status_md = render_status_md(repo_root, state, now_dt=now, git_info=effective_git)
    _atomic_write_text(paths["status"], status_md)


def _touch_session(
    state: dict[str, Any],
    conv_id: str,
    now_str: str,
    branch: str = "",
    status: str = "active",
) -> dict[str, Any]:
    cid = sanitize_text(conv_id or "default", 80) or "default"
    sessions = state.setdefault("sessions", {})
    sess = sessions.get(cid)
    if not isinstance(sess, dict):
        sess = {
            "status": status,
            "branch": sanitize_text(branch, 80),
            "touched_scopes": [],
            "touched_files": [],
            "started_at": now_str,
            "last_seen_at": now_str,
            "has_edits": False,
            "docs_synced": False,
        }
        sessions[cid] = sess
    else:
        sess["status"] = status
        sess["last_seen_at"] = now_str
        if branch:
            sess["branch"] = sanitize_text(branch, 80)
    return sess


def load_state(repo_root: Path | str | None = None, prune: bool = True, now_dt: datetime | None = None) -> dict[str, Any]:
    root = Path(repo_root) if repo_root else default_repo_root()
    paths = _state_paths(root)
    state = _load_state_unlocked(paths)
    if prune:
        prune_state(state, now_dt=now_dt)
    return state


def run_prune(
    repo_root: Path | str | None = None,
    now_dt: datetime | None = None,
    now_iso: str | None = None,
) -> dict[str, Any]:
    root = Path(repo_root) if repo_root else default_repo_root()
    now = _resolve_now(now_dt=now_dt, now_iso=now_iso)
    paths = _state_paths(root)
    with file_lock(paths["lock"]):
        state = _load_state_unlocked(paths)
        events = prune_state(state, now_dt=now)
        _save_state_unlocked(root, paths, state, events=events, now_dt=now)
    return {"pruned_events": len(events), "claims": len(state["claims"]), "sessions": len(state["sessions"])}


def claim_task(
    repo_root: Path | str | None,
    task: str,
    scopes: list[str],
    phase: str = "",
    gate: str = "G2",
    ttl_minutes: int = DEFAULT_CLAIM_TTL_MINUTES,
    conversation_id: str = "default",
    branch: str = "",
    now_dt: datetime | None = None,
    now_iso: str | None = None,
) -> dict[str, Any]:
    root = Path(repo_root) if repo_root else default_repo_root()
    now = _resolve_now(now_dt=now_dt, now_iso=now_iso)
    now_str = format_iso(now)
    ttl = max(1, min(int(ttl_minutes), 24 * 60))
    expires_str = format_iso(now + timedelta(minutes=ttl))
    conv_id = sanitize_text(conversation_id or "default", 80) or "default"
    clean_task = sanitize_text(task, 180)
    clean_scopes = sorted({sanitize_text(s, 80).rstrip("/") for s in scopes if sanitize_text(s, 80)})
    clean_gate = sanitize_text(gate or "G2", 8).upper()
    if clean_gate not in VALID_GATES:
        clean_gate = "G2"
    clean_branch = sanitize_text(branch, 80) or read_git_branch_fast(root)

    paths = _state_paths(root)
    with file_lock(paths["lock"]):
        state = _load_state_unlocked(paths)
        events = prune_state(state, now_dt=now)

        overlaps_found: list[dict[str, Any]] = []
        for other_claim in state["claims"].values():
            other_conv = str(other_claim.get("conversation_id") or "")
            if other_conv == conv_id or other_claim.get("status") != "active":
                continue
            for my_scope in clean_scopes:
                for other_scope in other_claim.get("scopes") or []:
                    if scopes_overlap(my_scope, other_scope):
                        detail = f"claim on {my_scope} overlaps active claim {other_claim.get('id')} ({other_scope})"
                        ov = _record_overlap(state, now_str, my_scope, other_conv, conv_id, detail)
                        overlaps_found.append(ov)
                        events.append(
                            {
                                "ts": now_str,
                                "type": "overlap",
                                "scope": my_scope,
                                "owner_conversation_id": other_conv,
                                "other_conversation_id": conv_id,
                                "detail": detail,
                            }
                        )

        claim_id = _new_id("clm")
        claim_phase = sanitize_text(phase or state["project"].get("phase") or "F0", 40)
        claim = {
            "id": claim_id,
            "conversation_id": conv_id,
            "task": clean_task,
            "phase": claim_phase,
            "gate": clean_gate,
            "scopes": clean_scopes,
            "branch": clean_branch,
            "created_at": now_str,
            "updated_at": now_str,
            "ttl_minutes": ttl,
            "expires_at": expires_str,
            "status": "active",
        }
        state["claims"][claim_id] = claim
        _touch_session(state, conv_id, now_str, branch=clean_branch, status="active")
        events.append(
            {
                "ts": now_str,
                "type": "claim",
                "claim_id": claim_id,
                "conversation_id": conv_id,
                "scopes": clean_scopes,
                "gate": clean_gate,
                "task": clean_task,
            }
        )
        _save_state_unlocked(root, paths, state, events=events, now_dt=now)

    return {"claim": claim, "overlaps": overlaps_found}


def heartbeat(
    repo_root: Path | str | None,
    conversation_id: str,
    ttl_minutes: int = DEFAULT_CLAIM_TTL_MINUTES,
    now_dt: datetime | None = None,
    now_iso: str | None = None,
) -> dict[str, Any]:
    root = Path(repo_root) if repo_root else default_repo_root()
    now = _resolve_now(now_dt=now_dt, now_iso=now_iso)
    now_str = format_iso(now)
    conv_id = sanitize_text(conversation_id or "default", 80) or "default"
    ttl = max(1, min(int(ttl_minutes), 24 * 60))
    expires_str = format_iso(now + timedelta(minutes=ttl))

    paths = _state_paths(root)
    updated_claims: list[str] = []
    with file_lock(paths["lock"]):
        state = _load_state_unlocked(paths)
        events = prune_state(state, now_dt=now)
        _touch_session(state, conv_id, now_str, branch=read_git_branch_fast(root), status="active")
        for cid, claim in state["claims"].items():
            if claim.get("conversation_id") == conv_id and claim.get("status") == "active":
                claim["updated_at"] = now_str
                claim["ttl_minutes"] = ttl
                claim["expires_at"] = expires_str
                updated_claims.append(cid)
        _save_state_unlocked(root, paths, state, events=events, now_dt=now)
    return {"conversation_id": conv_id, "updated_claims": updated_claims, "expires_at": expires_str}


def release_claim(
    repo_root: Path | str | None,
    claim_id: str | None = None,
    conversation_id: str | None = None,
    outcome: str = "",
    next_step: str = "",
    now_dt: datetime | None = None,
    now_iso: str | None = None,
) -> dict[str, Any]:
    root = Path(repo_root) if repo_root else default_repo_root()
    now = _resolve_now(now_dt=now_dt, now_iso=now_iso)
    now_str = format_iso(now)
    paths = _state_paths(root)
    released: list[dict[str, Any]] = []

    with file_lock(paths["lock"]):
        state = _load_state_unlocked(paths)
        events = prune_state(state, now_dt=now)

        target_ids: list[str] = []
        if claim_id:
            if claim_id in state["claims"]:
                target_ids.append(claim_id)
        elif conversation_id:
            conv_id = sanitize_text(conversation_id, 80)
            target_ids = [
                cid for cid, c in state["claims"].items() if c.get("conversation_id") == conv_id
            ]

        for cid in target_ids:
            claim = state["claims"].pop(cid, None)
            if claim:
                released.append(claim)
                events.append(
                    {
                        "ts": now_str,
                        "type": "release",
                        "claim_id": cid,
                        "conversation_id": claim.get("conversation_id", ""),
                        "scopes": claim.get("scopes", []),
                        "outcome": outcome,
                    }
                )

        if outcome and released:
            clean_outcome = sanitize_text(outcome, 200)
            clean_next = sanitize_text(next_step, 180)
            handoff_entry = {
                "timestamp": now_str,
                "conversation_id": released[0].get("conversation_id", ""),
                "task": sanitize_text(released[0].get("task", ""), 160),
                "outcome": clean_outcome,
                "next_step": clean_next,
                "phase": sanitize_text(released[0].get("phase", ""), 40),
            }
            handoffs = state.setdefault("recent_handoffs", [])
            handoffs.insert(0, handoff_entry)
            state["recent_handoffs"] = handoffs[:MAX_HANDOFFS]
            if clean_next:
                state["project"]["next_step"] = clean_next
            events.append(
                {
                    "ts": now_str,
                    "type": "handoff",
                    "conversation_id": handoff_entry["conversation_id"],
                    "task": handoff_entry["task"],
                    "outcome": clean_outcome,
                }
            )
        elif next_step:
            state["project"]["next_step"] = sanitize_text(next_step, 180)

        # Clean up overlaps tied to released claims.
        prune_state(state, now_dt=now)
        _save_state_unlocked(root, paths, state, events=events, now_dt=now)

    return {"released": [c["id"] for c in released]}


def add_blocker(
    repo_root: Path | str | None,
    severity: str,
    scope: str,
    summary: str,
    conversation_id: str = "default",
    now_dt: datetime | None = None,
    now_iso: str | None = None,
) -> dict[str, Any]:
    root = Path(repo_root) if repo_root else default_repo_root()
    now = _resolve_now(now_dt=now_dt, now_iso=now_iso)
    now_str = format_iso(now)
    sev = sanitize_text(severity, 16).lower()
    if sev not in VALID_SEVERITIES:
        raise ValueError(f"Invalid severity: {severity!r}. Expected one of {VALID_SEVERITIES}")
    blocker_id = _new_id("blk")
    blocker = {
        "id": blocker_id,
        "severity": sev,
        "scope": sanitize_text(scope, 80),
        "summary": sanitize_text(summary, 200),
        "status": "open",
        "reported_by": sanitize_text(conversation_id or "default", 80),
        "created_at": now_str,
        "resolved_at": None,
        "resolution": "",
    }
    paths = _state_paths(root)
    with file_lock(paths["lock"]):
        state = _load_state_unlocked(paths)
        events = prune_state(state, now_dt=now)
        state["blockers"][blocker_id] = blocker
        events.append(
            {
                "ts": now_str,
                "type": "blocker_add",
                "blocker_id": blocker_id,
                "severity": sev,
                "scope": blocker["scope"],
                "summary": blocker["summary"],
            }
        )
        _save_state_unlocked(root, paths, state, events=events, now_dt=now)
    return blocker


def resolve_blocker(
    repo_root: Path | str | None,
    blocker_id: str,
    resolution: str,
    now_dt: datetime | None = None,
    now_iso: str | None = None,
) -> dict[str, Any]:
    root = Path(repo_root) if repo_root else default_repo_root()
    now = _resolve_now(now_dt=now_dt, now_iso=now_iso)
    now_str = format_iso(now)
    paths = _state_paths(root)
    with file_lock(paths["lock"]):
        state = _load_state_unlocked(paths)
        events = prune_state(state, now_dt=now)
        blocker = state["blockers"].get(blocker_id)
        if not isinstance(blocker, dict):
            raise KeyError(f"Blocker not found: {blocker_id}")
        blocker["status"] = "resolved"
        blocker["resolved_at"] = now_str
        blocker["resolution"] = sanitize_text(resolution, 200)
        events.append(
            {
                "ts": now_str,
                "type": "blocker_resolve",
                "blocker_id": blocker_id,
                "resolution": blocker["resolution"],
            }
        )
        _save_state_unlocked(root, paths, state, events=events, now_dt=now)
    return blocker


def add_handoff(
    repo_root: Path | str | None,
    task: str,
    outcome: str,
    next_step: str = "",
    phase: str = "",
    conversation_id: str = "default",
    now_dt: datetime | None = None,
    now_iso: str | None = None,
) -> dict[str, Any]:
    root = Path(repo_root) if repo_root else default_repo_root()
    now = _resolve_now(now_dt=now_dt, now_iso=now_iso)
    now_str = format_iso(now)
    paths = _state_paths(root)
    with file_lock(paths["lock"]):
        state = _load_state_unlocked(paths)
        events = prune_state(state, now_dt=now)
        clean_next = sanitize_text(next_step, 180)
        entry = {
            "timestamp": now_str,
            "conversation_id": sanitize_text(conversation_id or "default", 80),
            "task": sanitize_text(task, 160),
            "outcome": sanitize_text(outcome, 200),
            "next_step": clean_next,
            "phase": sanitize_text(phase or state["project"].get("phase") or "F0", 40),
        }
        handoffs = state.setdefault("recent_handoffs", [])
        handoffs.insert(0, entry)
        state["recent_handoffs"] = handoffs[:MAX_HANDOFFS]
        if clean_next:
            state["project"]["next_step"] = clean_next
        events.append(
            {
                "ts": now_str,
                "type": "handoff",
                "conversation_id": entry["conversation_id"],
                "task": entry["task"],
                "outcome": entry["outcome"],
            }
        )
        _save_state_unlocked(root, paths, state, events=events, now_dt=now)
    return entry


def set_phase(
    repo_root: Path | str | None,
    phase: str,
    step: str | None = None,
    next_step: str | None = None,
    gate5_sync: str | None = None,
    now_dt: datetime | None = None,
    now_iso: str | None = None,
) -> dict[str, Any]:
    root = Path(repo_root) if repo_root else default_repo_root()
    now = _resolve_now(now_dt=now_dt, now_iso=now_iso)
    now_str = format_iso(now)
    paths = _state_paths(root)
    with file_lock(paths["lock"]):
        state = _load_state_unlocked(paths)
        events = prune_state(state, now_dt=now)
        proj = state.setdefault("project", {})
        proj["phase"] = sanitize_text(phase, 40)
        if step is not None:
            proj["step"] = sanitize_text(step, 160)
        if next_step is not None:
            proj["next_step"] = sanitize_text(next_step, 180)
        if gate5_sync is not None:
            proj["last_gate5_sync"] = sanitize_text(gate5_sync, 80)
        events.append(
            {
                "ts": now_str,
                "type": "set_phase",
                "phase": proj["phase"],
                "step": proj.get("step", ""),
                "next_step": proj.get("next_step", ""),
            }
        )
        _save_state_unlocked(root, paths, state, events=events, now_dt=now)
    return proj


def record_file_activity(
    repo_root: Path | str | None,
    conversation_id: str,
    rel_path: str,
    branch: str = "",
    now_dt: datetime | None = None,
    now_iso: str | None = None,
) -> dict[str, Any] | None:
    """Record a file edit/write from PostToolUse, auto-extending claims and detecting overlaps."""
    norm = _normalize_rel_path(rel_path)
    if not norm or is_state_path(norm):
        return None
    scope = infer_scope(norm)
    if not scope:
        return None

    root = Path(repo_root) if repo_root else default_repo_root()
    now = _resolve_now(now_dt=now_dt, now_iso=now_iso)
    now_str = format_iso(now)
    conv_id = sanitize_text(conversation_id or "default", 80) or "default"
    clean_branch = sanitize_text(branch, 80) or read_git_branch_fast(root)

    paths = _state_paths(root)
    overlaps_found: list[dict[str, Any]] = []
    with file_lock(paths["lock"]):
        state = _load_state_unlocked(paths)
        events = prune_state(state, now_dt=now)
        sess = _touch_session(state, conv_id, now_str, branch=clean_branch, status="active")
        sess["has_edits"] = True

        touched_files: list[str] = list(sess.get("touched_files") or [])
        safe_rel = sanitize_text(norm, 160)
        if safe_rel in touched_files:
            touched_files.remove(safe_rel)
        touched_files.append(safe_rel)
        sess["touched_files"] = touched_files[-MAX_TOUCHED_FILES:]

        touched_scopes = set(sess.get("touched_scopes") or [])
        touched_scopes.add(scope)
        sess["touched_scopes"] = sorted(touched_scopes)

        if scope == "docs/codebase":
            sess["docs_synced"] = True
        else:
            sess["docs_synced"] = False

        # Auto-extend TTL on active claims owned by this conversation.
        for claim in state["claims"].values():
            if claim.get("conversation_id") == conv_id and claim.get("status") == "active":
                ttl = max(1, int(claim.get("ttl_minutes") or DEFAULT_CLAIM_TTL_MINUTES))
                claim["updated_at"] = now_str
                claim["expires_at"] = format_iso(now + timedelta(minutes=ttl))

        # Detect non-blocking overlap with active claims owned by other conversations.
        for other_claim in state["claims"].values():
            other_conv = str(other_claim.get("conversation_id") or "")
            if other_conv == conv_id or other_claim.get("status") != "active":
                continue
            if any(scopes_overlap(scope, cs) for cs in (other_claim.get("scopes") or [])):
                detail = f"edit to {safe_rel} overlaps active claim {other_claim.get('id')} ({scope})"
                ov = _record_overlap(state, now_str, scope, other_conv, conv_id, detail)
                overlaps_found.append(ov)
                events.append(
                    {
                        "ts": now_str,
                        "type": "overlap",
                        "scope": scope,
                        "owner_conversation_id": other_conv,
                        "other_conversation_id": conv_id,
                        "detail": detail,
                    }
                )

        _save_state_unlocked(root, paths, state, events=events, now_dt=now)

    return {"scope": scope, "file": safe_rel, "overlaps": overlaps_found}


def on_session_start(
    repo_root: Path | str | None,
    conversation_id: str,
    max_chars: int = DEFAULT_BRIEFING_MAX_CHARS,
    now_dt: datetime | None = None,
    now_iso: str | None = None,
) -> str:
    """Prune stale state, register lightweight session, and return compact briefing."""
    root = Path(repo_root) if repo_root else default_repo_root()
    now = _resolve_now(now_dt=now_dt, now_iso=now_iso)
    now_str = format_iso(now)
    conv_id = sanitize_text(conversation_id or "default", 80) or "default"
    paths = _state_paths(root)
    git_info = get_git_snapshot(root)
    branch = git_info.get("branch") or read_git_branch_fast(root)

    with file_lock(paths["lock"]):
        state = _load_state_unlocked(paths)
        events = prune_state(state, now_dt=now)
        _touch_session(state, conv_id, now_str, branch=branch, status="active")
        _save_state_unlocked(root, paths, state, events=events, now_dt=now, git_info=git_info)

    return build_briefing(
        root,
        conversation_id=conv_id,
        max_chars=max_chars,
        now_dt=now,
        state=state,
        git_info=git_info,
    )


def on_session_stop(
    repo_root: Path | str | None,
    conversation_id: str,
    now_dt: datetime | None = None,
    now_iso: str | None = None,
) -> None:
    """Mark editing/claiming sessions awaiting_user or drop ephemeral read-only sessions."""
    root = Path(repo_root) if repo_root else default_repo_root()
    now = _resolve_now(now_dt=now_dt, now_iso=now_iso)
    now_str = format_iso(now)
    conv_id = sanitize_text(conversation_id or "default", 80) or "default"
    paths = _state_paths(root)

    with file_lock(paths["lock"]):
        state = _load_state_unlocked(paths)
        events = prune_state(state, now_dt=now)
        sess = state["sessions"].get(conv_id)
        has_claim = any(
            c.get("conversation_id") == conv_id and c.get("status") == "active"
            for c in state["claims"].values()
        )
        if isinstance(sess, dict):
            if sess.get("has_edits") or has_claim:
                sess["status"] = "awaiting_user"
                sess["last_seen_at"] = now_str
            else:
                state["sessions"].pop(conv_id, None)
        _save_state_unlocked(root, paths, state, events=events, now_dt=now)


def build_briefing(
    repo_root: Path | str | None = None,
    conversation_id: str = "",
    max_chars: int = DEFAULT_BRIEFING_MAX_CHARS,
    now_dt: datetime | None = None,
    state: dict[str, Any] | None = None,
    git_info: dict[str, Any] | None = None,
) -> str:
    """Build a bounded <= max_chars operational memory briefing for SessionStart."""
    root = Path(repo_root) if repo_root else default_repo_root()
    now = _resolve_now(now_dt=now_dt)
    limit = max(200, int(max_chars))
    conv_id = sanitize_text(conversation_id, 80) if conversation_id else ""

    state = state if state is not None else load_state(root, prune=True, now_dt=now)
    proj = state.get("project") or {}
    git_info = git_info if git_info is not None else get_git_snapshot(root)
    idx_info = read_index_summary(root)

    header = "[NUKA LIVE PROJECT MEMORY - OPERATIONAL DATA ONLY]"
    footer = (
        "Pointers: .agents/state/STATUS.md | docs/codebase/INDEX.md | "
        "CLI: python .agents/scripts/project_memory.py (claim|release|blocker|status)"
    )

    lines: list[str] = [header]

    # 1. Live Git + Project Phase + Spike summary
    if git_info.get("available"):
        git_part = (
            f"Git: {git_info.get('branch') or 'unknown'}@{git_info.get('head') or 'none'} "
            f"({git_info.get('dirty', 0)} dirty)"
        )
    else:
        git_part = "Git: unavailable"
    phase_part = f"Phase: {sanitize_text(proj.get('phase') or 'F0', 30)}"
    if proj.get("step"):
        phase_part += f" | Step: {sanitize_text(proj.get('step'), 80)}"
    lines.append(f"{git_part} | {phase_part}")
    if idx_info.get("spike_line"):
        lines.append(f"Spike: {sanitize_text(idx_info['spike_line'], 160)}")

    # 2. Active Claims & Parallel Agents
    claims = sorted(
        (c for c in (state.get("claims") or {}).values() if isinstance(c, dict)),
        key=lambda c: (
            0 if (conv_id and c.get("conversation_id") == conv_id) else 1,
            c.get("expires_at", ""),
        ),
    )
    lines.append("Active Claims:")
    if claims:
        for c in claims[:4]:
            owner = str(c.get("conversation_id") or "")
            if conv_id:
                tag = "[THIS SESSION]" if owner == conv_id else "[OTHER AGENT]"
            else:
                tag = f"[{_short_id(owner)}]"
            scopes = ",".join(sanitize_text(s, 32) for s in (c.get("scopes") or [])[:3])
            ttl_m = _ttl_remaining_minutes(c, now)
            lines.append(
                f"- {tag} {sanitize_text(c.get('id'), 16)} [{sanitize_text(c.get('gate'), 6)}] "
                f"scopes={scopes} ttl={ttl_m}m: {sanitize_text(c.get('task'), 72)}"
            )
        if len(claims) > 4:
            lines.append(f"- (+{len(claims) - 4} more claims in STATUS.md)")
    else:
        lines.append("- None")

    # Other active sessions currently touching files
    other_sessions = [
        (sid, s)
        for sid, s in (state.get("sessions") or {}).items()
        if isinstance(s, dict)
        and sid != conv_id
        and s.get("has_edits")
        and s.get("status") in ("active", "awaiting_user")
    ]
    if other_sessions:
        other_sessions.sort(key=lambda item: item[1].get("last_seen_at", ""), reverse=True)
        for sid, s in other_sessions[:3]:
            scopes = ",".join(sanitize_text(sc, 30) for sc in (s.get("touched_scopes") or [])[:3])
            lines.append(
                f"- [OTHER AGENT] session {_short_id(sid)} ({sanitize_text(s.get('status'), 14)}) "
                f"editing scopes={scopes}"
            )

    overlaps = state.get("overlaps") or []
    if overlaps:
        for ov in overlaps[-3:]:
            lines.append(
                f"- OVERLAP {sanitize_text(ov.get('scope'), 40)}: "
                f"{_short_id(ov.get('owner_conversation_id', ''))} vs "
                f"{_short_id(ov.get('other_conversation_id', ''))} - "
                f"{sanitize_text(ov.get('detail'), 80)}"
            )

    # 3. Open Blockers
    open_blockers = sorted(
        (
            b
            for b in (state.get("blockers") or {}).values()
            if isinstance(b, dict) and b.get("status") == "open"
        ),
        key=lambda b: (SEVERITY_RANK.get(str(b.get("severity")), 99), b.get("created_at", "")),
    )
    lines.append("Open Blockers:")
    if open_blockers:
        for b in open_blockers[:4]:
            lines.append(
                f"- [{sanitize_text(b.get('severity'), 10)}] {sanitize_text(b.get('id'), 16)} "
                f"({sanitize_text(b.get('scope'), 32)}): {sanitize_text(b.get('summary'), 80)}"
            )
        if len(open_blockers) > 4:
            lines.append(f"- (+{len(open_blockers) - 4} more blockers in STATUS.md)")
    else:
        lines.append("- None")

    # 4. Recent Handoffs + Next Step
    handoffs = state.get("recent_handoffs") or []
    lines.append("Recent Handoffs:")
    if handoffs:
        for h in handoffs[:3]:
            lines.append(
                f"- {sanitize_text(h.get('task'), 56)} -> {sanitize_text(h.get('outcome'), 72)}"
            )
    else:
        lines.append("- None")

    if proj.get("next_step"):
        lines.append(f"Next Step: {sanitize_text(proj.get('next_step'), 120)}")

    lines.append(footer)

    # Sanitize every line to guarantee zero forbidden symbols and strict budget.
    text = "\n".join(sanitize_text(line, 240) for line in lines)
    if len(text) <= limit:
        return text

    # Reserve room for footer and truncate body cleanly.
    safe_footer = sanitize_text(footer, min(len(footer), max(60, limit // 4)))
    body_budget = max(40, limit - len(safe_footer) - 6)
    body = text[:body_budget].rstrip()
    result = f"{body}...\n{safe_footer}"
    if len(result) > limit:
        return result[: limit - 3].rstrip() + "..."
    return result


def _add_repo_root_arg(parser: argparse.ArgumentParser, suppress_default: bool = False) -> None:
    if suppress_default:
        parser.add_argument("--repo-root", default=argparse.SUPPRESS, help="Repository root path")
    else:
        parser.add_argument("--repo-root", default=None, help="Repository root path")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Nuka operational memory state manager")
    _add_repo_root_arg(parser, suppress_default=False)
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="Show current operational state")
    _add_repo_root_arg(p_status, suppress_default=True)
    p_status.add_argument("--json", action="store_true", help="Emit JSON output")

    p_brief = sub.add_parser("briefing", help="Emit compact SessionStart briefing")
    _add_repo_root_arg(p_brief, suppress_default=True)
    p_brief.add_argument("--conversation-id", default="", help="Current conversation ID")
    p_brief.add_argument("--max-chars", type=int, default=DEFAULT_BRIEFING_MAX_CHARS)

    p_claim = sub.add_parser("claim", help="Claim a task and logical scope(s)")
    _add_repo_root_arg(p_claim, suppress_default=True)
    p_claim.add_argument("--task", required=True, help="Short task description")
    p_claim.add_argument("--scope", action="append", required=True, help="Scope (repeatable)")
    p_claim.add_argument("--phase", default="", help="Project phase label")
    p_claim.add_argument("--gate", default="G2", choices=VALID_GATES, help="Workflow gate")
    p_claim.add_argument("--ttl", type=int, default=DEFAULT_CLAIM_TTL_MINUTES, help="TTL in minutes")
    p_claim.add_argument("--conversation-id", default="default", help="Owner conversation ID")

    p_hb = sub.add_parser("heartbeat", help="Extend active claims TTL for a session")
    _add_repo_root_arg(p_hb, suppress_default=True)
    p_hb.add_argument("--conversation-id", required=True, help="Conversation ID")
    p_hb.add_argument("--ttl", type=int, default=DEFAULT_CLAIM_TTL_MINUTES, help="TTL in minutes")

    p_rel = sub.add_parser("release", help="Release claim(s) and optionally record handoff")
    _add_repo_root_arg(p_rel, suppress_default=True)
    grp = p_rel.add_mutually_exclusive_group(required=True)
    grp.add_argument("--claim-id", help="Specific claim ID to release")
    grp.add_argument("--conversation-id", help="Release all claims owned by conversation ID")
    p_rel.add_argument("--outcome", default="", help="Optional handoff outcome summary")
    p_rel.add_argument("--next-step", default="", help="Optional next step")

    p_blk = sub.add_parser("blocker", help="Manage blockers")
    _add_repo_root_arg(p_blk, suppress_default=True)
    blk_sub = p_blk.add_subparsers(dest="blocker_command", required=True)

    p_blk_add = blk_sub.add_parser("add", help="Add an open blocker")
    _add_repo_root_arg(p_blk_add, suppress_default=True)
    p_blk_add.add_argument("--severity", required=True, choices=VALID_SEVERITIES)
    p_blk_add.add_argument("--scope", required=True)
    p_blk_add.add_argument("--summary", required=True)
    p_blk_add.add_argument("--conversation-id", default="default")

    p_blk_res = blk_sub.add_parser("resolve", help="Resolve an open blocker")
    _add_repo_root_arg(p_blk_res, suppress_default=True)
    p_blk_res.add_argument("--id", required=True, help="Blocker ID")
    p_blk_res.add_argument("--resolution", required=True)

    p_ho = sub.add_parser("handoff", help="Record a recent handoff")
    _add_repo_root_arg(p_ho, suppress_default=True)
    p_ho.add_argument("--task", required=True)
    p_ho.add_argument("--outcome", required=True)
    p_ho.add_argument("--next-step", default="")
    p_ho.add_argument("--phase", default="")
    p_ho.add_argument("--conversation-id", default="default")

    p_phase = sub.add_parser("set-phase", help="Update project phase/step metadata")
    _add_repo_root_arg(p_phase, suppress_default=True)
    p_phase.add_argument("--phase", required=True)
    p_phase.add_argument("--step", default=None)
    p_phase.add_argument("--next-step", default=None)
    p_phase.add_argument("--gate5-sync", default=None)

    p_prune = sub.add_parser("prune", help="Prune expired claims and stale sessions")
    _add_repo_root_arg(p_prune, suppress_default=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    root = Path(args.repo_root) if args.repo_root else default_repo_root()

    if args.command == "status":
        state = load_state(root, prune=True)
        if args.json:
            sys.stdout.write(json.dumps(state, indent=2, ensure_ascii=True) + "\n")
        else:
            sys.stdout.write(render_status_md(root, state))
        return 0

    if args.command == "briefing":
        sys.stdout.write(
            build_briefing(root, conversation_id=args.conversation_id, max_chars=args.max_chars) + "\n"
        )
        return 0

    if args.command == "claim":
        res = claim_task(
            root,
            task=args.task,
            scopes=args.scope,
            phase=args.phase,
            gate=args.gate,
            ttl_minutes=args.ttl,
            conversation_id=args.conversation_id,
        )
        sys.stdout.write(json.dumps(res, indent=2, ensure_ascii=True) + "\n")
        return 0

    if args.command == "heartbeat":
        res = heartbeat(root, conversation_id=args.conversation_id, ttl_minutes=args.ttl)
        sys.stdout.write(json.dumps(res, indent=2, ensure_ascii=True) + "\n")
        return 0

    if args.command == "release":
        res = release_claim(
            root,
            claim_id=args.claim_id,
            conversation_id=args.conversation_id,
            outcome=args.outcome,
            next_step=args.next_step,
        )
        sys.stdout.write(json.dumps(res, indent=2, ensure_ascii=True) + "\n")
        return 0

    if args.command == "blocker":
        if args.blocker_command == "add":
            res = add_blocker(
                root,
                severity=args.severity,
                scope=args.scope,
                summary=args.summary,
                conversation_id=args.conversation_id,
            )
        else:
            res = resolve_blocker(root, blocker_id=args.id, resolution=args.resolution)
        sys.stdout.write(json.dumps(res, indent=2, ensure_ascii=True) + "\n")
        return 0

    if args.command == "handoff":
        res = add_handoff(
            root,
            task=args.task,
            outcome=args.outcome,
            next_step=args.next_step,
            phase=args.phase,
            conversation_id=args.conversation_id,
        )
        sys.stdout.write(json.dumps(res, indent=2, ensure_ascii=True) + "\n")
        return 0

    if args.command == "set-phase":
        res = set_phase(
            root,
            phase=args.phase,
            step=args.step,
            next_step=args.next_step,
            gate5_sync=args.gate5_sync,
        )
        sys.stdout.write(json.dumps(res, indent=2, ensure_ascii=True) + "\n")
        return 0

    if args.command == "prune":
        res = run_prune(root)
        sys.stdout.write(json.dumps(res, indent=2, ensure_ascii=True) + "\n")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
