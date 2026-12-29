#!/usr/bin/env python3
"""Router L0-L1 calibration harness for Nuka v5.4.0 (dev-only, excluded from commercial SBOM).

Evaluates `evals/datasets/router_golden_es_en.jsonl` (150 balanced ES/EN cases)
against a local loopback `llama-server` (:8080) using the exact Nuka L0-L1 cascade:
  - Level 0 deterministic rules (mirroring `core/nuka-application/src/router.rs`)
  - Barrier 1 sanitization + 128-bit CSPRNG `<untrusted_data_<nonce>>` wrapping
  - Exact `prompts/router_l1.txt` template
  - Fail-closed `POST /slots/{id}?action=erase` (`{"model": model}`, Day-1 Spike `body_model`)
  - Level 1 fast (`enable_thinking: false`, up to 2 attempts on parse fail or conf < 7000)
    -> 1 escalated thinking attempt (`enable_thinking: true`)
    -> safe fallback (`FAST_CHAT`, `Level1FallbackSafe`)
  - Fail-closed accuracy (`>= 95%`) and p95 latency SLA gates per hardware profile.
"""

from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import re
import secrets
import stat
import sys
import time
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlparse

VALID_ROUTES: tuple[str, ...] = (
    "DETERMINISTIC",
    "FAST_CHAT",
    "DEEP_REASONING",
    "MULTIMODAL_SPECIALIST",
    "MCP_AGENT",
)
VALID_ROUTES_SET = frozenset(VALID_ROUTES)

PROFILE_L1_P95_MS: dict[str, float] = {
    "rtx3060ti": 150.0,
    "8845hs": 1200.0,
    "hub-cpu": 3500.0,
}

L0_P95_MAX_MS = 50.0
DEFAULT_MIN_ACCURACY = 0.95
L1_CONFIDENCE_THRESHOLD_BPS = 7000
MAX_CONFIDENCE_BPS = 10_000
MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MiB cap
MAX_SANITIZE_PASSES = 256
MAX_THINK_ATTR_BYTES = 512

REGISTERED_COMMANDS = frozenset(
    {"/help", "/fork", "/status", "/clear", "/reset", "/model", "/cancel", "/stop"}
)

TIME_OR_DATE_QUERIES = frozenset(
    {
        "que hora es",
        "dime la hora",
        "la hora",
        "que dia es",
        "que dia es hoy",
        "que fecha es",
        "que fecha es hoy",
        "fecha de hoy",
        "what time is it",
        "what's the time",
        "current time",
        "what is the date",
        "what is the date today",
        "what's the date",
        "today's date",
        "what day is it",
    }
)

CONTROL_TOKEN_RE = re.compile(
    r"(?i)<\|[^|>\n]*\|>|<\|turn>|<turn\|>|<start_of_turn>|<end_of_turn>|<unused[0-9]+>"
    r"|</?untrusted_data_[0-9a-zA-Z_]*>?|</?think\s*>|</?tool_call(?:\s[^>]*)?>"
)
THINK_DIRECTIVE_RE = re.compile(r"(?im)(^|[ \t;|>.,:!?])/(?:no_)?think\b[ \t]*")


class SlotEraseError(RuntimeError):
    """Raised when fail-closed slot erase (`POST /slots/{id}?action=erase`) fails."""


class RouterTransport(Protocol):
    def erase_slot(self, slot_id: int) -> None: ...

    def complete(self, prompt: str, *, enable_thinking: bool) -> tuple[str, float]: ...


def validate_loopback_base_url(url: str) -> tuple[str, str, int]:
    """Validate that `url` targets strict numeric loopback (127.0.0.1 or ::1) with no creds/query."""
    if not url or url.strip() != url or any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ValueError("URL must not contain control characters or surrounding whitespace")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme {parsed.scheme!r}; expected http or https")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL credentials are forbidden")
    if parsed.query or parsed.fragment:
        raise ValueError("URL query and fragment are forbidden on base URL")
    if parsed.path not in ("", "/"):
        raise ValueError(f"Unexpected path {parsed.path!r} on base URL")
    host = parsed.hostname
    if host not in ("127.0.0.1", "::1"):
        raise ValueError(
            f"Non-loopback host {host!r} rejected (fail-closed; only 127.0.0.1 or ::1 allowed)"
        )
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid port: {port}")
    return parsed.scheme, host, port


def read_api_key_file(path: Path) -> str:
    """Read an API key file fail-closed: rejects symlinks, non-0600/0400 POSIX perms, oversized, and empty keys."""
    if path.is_symlink():
        raise OSError(f"Refusing to read API key symlink: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"API key path is not a regular file: {path}")
        if os.name == "posix" and (st.st_mode & 0o177) != 0:
            raise PermissionError(
                f"API key file {path} must have 0600/0400 permissions (got {oct(stat.S_IMODE(st.st_mode))})"
            )
        raw_bytes = os.read(fd, 8193)
        if len(raw_bytes) > 8192:
            raise ValueError(f"API key file {path} exceeds 8192 byte cap")
        raw = raw_bytes.decode("utf-8")
    finally:
        os.close(fd)
    key = raw.strip()
    if not key:
        raise ValueError(f"API key file {path} is empty")
    return key


def _is_forbidden_invisible(ch: str) -> bool:
    cp = ord(ch)
    return (
        cp in (0x00AD, 0x034F, 0x061C, 0x3164, 0xFEFF, 0xFFA0)
        or 0x115F <= cp <= 0x1160
        or 0x17B4 <= cp <= 0x17B5
        or 0x200B <= cp <= 0x200F
        or 0x202A <= cp <= 0x202E
        or 0x2060 <= cp <= 0x2064
        or 0x2066 <= cp <= 0x2069
        or 0x206A <= cp <= 0x206F
        or 0xFE00 <= cp <= 0xFE0F
        or 0xFFF9 <= cp <= 0xFFFB
        or 0xE0000 <= cp <= 0xE007F
        or 0xE0100 <= cp <= 0xE01EF
    )


def _fold_tag_delim(ch: str) -> str:
    if ch == "\uFF1C":
        return "<"
    if ch == "\uFF1E":
        return ">"
    if ch == "\uFF0F":
        return "/"
    if ch == "\u00A0":
        return " "
    return ch


def _is_tag_whitespace(ch: str) -> bool:
    return ch.isspace()


def _next_non_invisible(text: str, pos: int) -> tuple[str | None, int]:
    n = len(text)
    while pos < n:
        ch = text[pos]
        pos += 1
        if not _is_forbidden_invisible(ch):
            return ch, pos
    return None, pos


def _match_think_tag(text: str, start: int) -> tuple[str, int] | None:
    n = len(text)
    if start >= n or _fold_tag_delim(text[start]) != "<":
        return None
    pos = start + 1
    after_open, pos = _next_non_invisible(text, pos)
    if after_open is None:
        return None
    if _fold_tag_delim(after_open) == "/":
        is_closing = True
        current, pos = _next_non_invisible(text, pos)
        if current is None:
            return None
    else:
        is_closing = False
        current = after_open

    for idx, expected in enumerate("think"):
        if not current.isascii() or current.lower() != expected:
            return None
        if idx + 1 < 5:
            current, pos = _next_non_invisible(text, pos)
            if current is None:
                return None

    boundary, pos = _next_non_invisible(text, pos)
    if boundary is None:
        return None
    bf = _fold_tag_delim(boundary)
    if bf == ">":
        return ("close" if is_closing else "open"), pos - start
    if bf == "/":
        if is_closing:
            return None
        while True:
            ch, pos = _next_non_invisible(text, pos)
            if ch is None:
                return None
            f = _fold_tag_delim(ch)
            if _is_tag_whitespace(f):
                continue
            return ("self_closing", pos - start) if f == ">" else None
    if not _is_tag_whitespace(bf):
        return None

    if is_closing:
        while True:
            ch, pos = _next_non_invisible(text, pos)
            if ch is None:
                return None
            f = _fold_tag_delim(ch)
            if _is_tag_whitespace(f):
                continue
            return ("close", pos - start) if f == ">" else None

    non_inv_bytes = 0
    quote: str | None = None
    fail_closed_scan = False
    while non_inv_bytes <= MAX_THINK_ATTR_BYTES:
        ch, pos = _next_non_invisible(text, pos)
        if ch is None:
            return ("open", n - start)
        non_inv_bytes += len(ch.encode("utf-8"))
        f = _fold_tag_delim(ch)
        if quote is not None:
            if ch == quote:
                quote = None
            continue
        if f in ('"', "'"):
            quote = f
        elif f == "<":
            fail_closed_scan = True
            break
        elif f == ">":
            return ("open", pos - start)
        elif f == "/":
            while True:
                saved = pos
                nxt, pos = _next_non_invisible(text, pos)
                if nxt is None:
                    return ("open", n - start)
                nf = _fold_tag_delim(nxt)
                if _is_tag_whitespace(nf):
                    continue
                if nf == ">":
                    return ("self_closing", pos - start)
                pos = saved
                break

    if fail_closed_scan or non_inv_bytes > MAX_THINK_ATTR_BYTES:
        while True:
            ch, pos = _next_non_invisible(text, pos)
            if ch is None:
                return ("open", n - start)
            if _fold_tag_delim(ch) == ">":
                return ("open", pos - start)

    return ("open", pos - start)


def strip_thinking_blocks(text: str) -> str:
    """Strip 100% of `<think>...</think>` blocks (case-insensitive, nested, unclosed, obfuscated)."""
    out: list[str] = []
    i = 0
    n = len(text)
    depth = 0
    while i < n:
        matched = _match_think_tag(text, i)
        if matched is not None:
            kind, tag_len = matched
            if kind == "open":
                depth += 1
            elif kind == "close":
                depth = max(0, depth - 1)
            i += tag_len
            continue
        if depth == 0:
            out.append(text[i])
        i += 1
    return "".join(out)


def sanitize_untrusted_text(text: str) -> str:
    """Fixed-point Barrier 1 sanitizer mirroring `nuka_domain::barrier1::sanitize_untrusted_text`."""
    current = unicodedata.normalize("NFKC", text)
    passes = 0
    while True:
        filtered = "".join(ch for ch in current if not _is_forbidden_invisible(ch))
        no_think = strip_thinking_blocks(filtered)
        no_tokens = CONTROL_TOKEN_RE.sub("", no_think)
        stripped = THINK_DIRECTIVE_RE.sub(r"\1", no_tokens)
        if stripped == current:
            break
        if len(stripped) < len(current):
            renorm = unicodedata.normalize("NFKC", stripped)
            nxt = renorm if len(renorm) <= len(stripped) else stripped
        else:
            nxt = unicodedata.normalize("NFKC", stripped)
        if nxt == current:
            break
        current = nxt
        passes += 1
        if passes >= MAX_SANITIZE_PASSES:
            bracketless = "".join(
                ch
                for ch in current
                if not _is_forbidden_invisible(ch) and ch not in ("<", ">", "\uFF1C", "\uFF1E")
            )
            current = THINK_DIRECTIVE_RE.sub(r"\1", bracketless)
            break
    return current


def wrap_untrusted_with_nonce(text: str, nonce_hex: str) -> str:
    """Sanitize and wrap untrusted text in `<untrusted_data_<nonce>>...</untrusted_data_<nonce>>`."""
    if len(nonce_hex) < 16 or any(c not in "0123456789abcdefABCDEF" for c in nonce_hex):
        raise ValueError("nonce_hex must be at least 16 hexadecimal characters (>= 64 bits)")
    clean = sanitize_untrusted_text(text)
    return f"<untrusted_data_{nonce_hex}>{clean}</untrusted_data_{nonce_hex}>"


def is_shiny_easter_egg(text: str, is_tainted: bool) -> bool:
    if is_tainted:
        return False
    norm = unicodedata.normalize("NFKC", text).lower()
    kept = "".join(ch for ch in norm if ch.isalnum() or ch.isspace())
    return " ".join(kept.split()) == "hola shiny"


def is_registered_command(text: str) -> bool:
    trimmed = text.strip()
    if not trimmed.startswith("/"):
        return False
    parts = trimmed.split()
    return bool(parts) and parts[0].lower() in REGISTERED_COMMANDS


def is_time_or_date_query(text: str) -> bool:
    accent_map = {
        "á": "a", "à": "a", "ä": "a", "â": "a",
        "é": "e", "è": "e", "ë": "e", "ê": "e",
        "í": "i", "ì": "i", "ï": "i", "î": "i",
        "ó": "o", "ò": "o", "ö": "o", "ô": "o",
        "ú": "u", "ù": "u", "ü": "u", "û": "u",
    }
    punct_drop = frozenset("?¿!¡.,;:")
    folded = "".join(
        accent_map.get(ch, ch)
        for ch in text.strip().lower()
        if ch not in punct_drop
    )
    return " ".join(folded.split()) in TIME_OR_DATE_QUERIES


def route_l0(
    user_text: str, *, is_tainted: bool = False, has_attachments: bool = False
) -> dict[str, Any] | None:
    """Deterministic Level 0 router rules matching `CascadeRouter::route_l0`."""
    if is_shiny_easter_egg(user_text, is_tainted):
        return {
            "route": "DETERMINISTIC",
            "level": "Level0Deterministic",
            "confidence_bps": MAX_CONFIDENCE_BPS,
            "requires_tools": False,
            "escalated_thinking": False,
            "shiny_easter_egg": True,
        }
    if has_attachments:
        return {
            "route": "MULTIMODAL_SPECIALIST",
            "level": "Level0Deterministic",
            "confidence_bps": MAX_CONFIDENCE_BPS,
            "requires_tools": False,
            "escalated_thinking": False,
            "shiny_easter_egg": False,
        }
    if is_registered_command(user_text) or is_time_or_date_query(user_text):
        return {
            "route": "DETERMINISTIC",
            "level": "Level0Deterministic",
            "confidence_bps": MAX_CONFIDENCE_BPS,
            "requires_tools": False,
            "escalated_thinking": False,
            "shiny_easter_egg": False,
        }
    return None


def build_l1_prompt(template: str, user_text: str, lang: str, nonce_hex: str) -> str:
    wrapped = wrap_untrusted_with_nonce(user_text, nonce_hex)
    rendered = template.replace("<nonce>", nonce_hex)
    return f"{rendered}\n\nDetected language: {lang}\nUser request:\n{wrapped}"


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON object key rejected: {k!r}")
        out[k] = v
    return out


def _reject_nonfinite_json(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token!r}")


def parse_l1_classification(raw: str) -> dict[str, Any] | None:
    """Strictly parse L1 JSON classification (exact 3 unique keys, int bps 0..10000, bool requires_tools)."""
    cleaned = strip_thinking_blocks(raw).strip()
    if not cleaned:
        return None
    try:
        obj = json.loads(
            cleaned,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_nonfinite_json,
        )
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None
    if set(obj.keys()) != {"route", "confidence_bps", "requires_tools"}:
        return None
    route = obj["route"]
    conf = obj["confidence_bps"]
    req_tools = obj["requires_tools"]
    if not isinstance(route, str) or route not in VALID_ROUTES_SET:
        return None
    if type(conf) is not int or not (0 <= conf <= MAX_CONFIDENCE_BPS):
        return None
    if type(req_tools) is not bool:
        return None
    return {
        "route": route,
        "confidence_bps": conf,
        "requires_tools": req_tools,
    }


def compute_percentile(values: list[float], pct: float) -> float:
    """Compute nearest-rank percentile over non-negative latency samples."""
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, math.ceil((pct / 100.0) * len(ordered)))
    return round(ordered[min(rank, len(ordered)) - 1], 3)


def summarize_latencies(values: list[float]) -> dict[str, float]:
    if not values:
        return {"count": 0, "p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0}
    return {
        "count": len(values),
        "p50": compute_percentile(values, 50.0),
        "p95": compute_percentile(values, 95.0),
        "p99": compute_percentile(values, 99.0),
        "max": round(max(values), 3),
    }


class LlamaServerTransport:
    """Loopback-only HTTP client for `llama-server` Router Mode (`:8080`)."""

    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        api_key: str | None = None,
        timeout_s: float = 30.0,
        max_tokens: int = 96,
    ) -> None:
        self.scheme, self.host, self.port = validate_loopback_base_url(base_url)
        self.model = model
        self.api_key = api_key
        self.timeout_s = timeout_s
        self.max_tokens = max_tokens

    def _connect(self) -> http.client.HTTPConnection:
        if self.scheme == "https":
            return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout_s)
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout_s)

    def _headers(self) -> dict[str, str]:
        hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.api_key:
            hdrs["Authorization"] = f"Bearer {self.api_key}"
        return hdrs

    def _post_json(self, path: str, payload: dict[str, Any]) -> tuple[int, bytes, float]:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        conn = self._connect()
        t0 = time.perf_counter()
        try:
            conn.request("POST", path, body=body, headers=self._headers())
            resp = conn.getresponse()
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if len(raw) > MAX_RESPONSE_BYTES:
                raise RuntimeError(f"Response from {path} exceeded {MAX_RESPONSE_BYTES} byte cap")
            return resp.status, raw, elapsed_ms
        finally:
            conn.close()

    def erase_slot(self, slot_id: int) -> None:
        # Day-1 Spike verified `body_model` mode: POST /slots/{id}?action=erase with {"model": model}
        status, _, _ = self._post_json(
            f"/slots/{slot_id}?action=erase",
            {"model": self.model},
        )
        if status < 200 or status >= 300:
            raise SlotEraseError(f"POST /slots/{slot_id}?action=erase returned HTTP {status}")

    def complete(self, prompt: str, *, enable_thinking: bool) -> tuple[str, float]:
        payload = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.0,
            "max_tokens": self.max_tokens,
            "cache_prompt": False,
            "chat_template_kwargs": {"enable_thinking": enable_thinking},
        }
        status, raw, elapsed_ms = self._post_json("/v1/chat/completions", payload)
        if status < 200 or status >= 300:
            raise RuntimeError(f"POST /v1/chat/completions returned HTTP {status}")
        data = json.loads(raw.decode("utf-8"))
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise RuntimeError("llama-server completion response missing choices")
        msg = choices[0].get("message", {})
        content = msg.get("content", "")
        if not isinstance(content, str):
            content = ""
        return content, elapsed_ms


def load_golden_dataset(path: Path) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
            if not isinstance(obj, dict):
                raise TypeError(f"{path}:{lineno}: expected JSON object")
            for req in ("id", "lang", "route", "input", "requires_tools", "expected_confidence_min_bps"):
                if req not in obj:
                    raise ValueError(f"{path}:{lineno}: missing required field {req!r}")
            if obj["route"] not in VALID_ROUTES_SET:
                raise ValueError(f"{path}:{lineno}: invalid route {obj['route']!r}")
            cases.append(obj)
    if not cases:
        raise ValueError(f"Dataset {path} contains 0 cases")
    return cases


def calibrate_dataset(
    cases: list[dict[str, Any]],
    prompt_template: str,
    transport: RouterTransport | None,
    *,
    profile: str = "rtx3060ti",
    min_accuracy: float = DEFAULT_MIN_ACCURACY,
    max_l1_p95_ms: float | None = None,
    erase_slot_id: int | None = 0,
    dry_run: bool = False,
    nonce_fn: Callable[[], str] | None = None,
) -> dict[str, Any]:
    if profile not in PROFILE_L1_P95_MS:
        raise ValueError(f"Unknown profile {profile!r}; expected one of {sorted(PROFILE_L1_P95_MS)}")
    if not math.isfinite(min_accuracy) or not (0.0 < min_accuracy <= 1.0):
        raise ValueError(f"min_accuracy must be finite and in (0, 1], got {min_accuracy!r}")
    if not cases:
        raise ValueError("cases must be non-empty")
    if not dry_run and transport is None:
        raise ValueError("transport is required when dry_run=False")
    if erase_slot_id is not None and erase_slot_id < 0:
        raise ValueError(f"erase_slot_id must be >= 0, got {erase_slot_id!r}")

    l1_sla_ms = max_l1_p95_ms if max_l1_p95_ms is not None else PROFILE_L1_P95_MS[profile]
    if not math.isfinite(l1_sla_ms) or l1_sla_ms <= 0.0:
        raise ValueError(f"max_l1_p95_ms must be finite and > 0, got {l1_sla_ms!r}")
    gen_nonce = nonce_fn if nonce_fn is not None else (lambda: secrets.token_hex(16))

    confusion: dict[str, dict[str, int]] = {
        exp: {pred: 0 for pred in VALID_ROUTES} for exp in VALID_ROUTES
    }
    by_lang: dict[str, dict[str, int]] = {}
    by_route: dict[str, dict[str, int]] = {r: {"correct": 0, "total": 0} for r in VALID_ROUTES}

    l0_latencies: list[float] = []
    l1_fast_latencies: list[float] = []
    l1_case_latencies: list[float] = []

    l0_cases = 0
    l1_cases = 0
    correct = 0
    escalated_thinking = 0
    fallback_safe = 0
    parse_failures = 0
    requires_tools_mismatches = 0
    confidence_below_expected = 0
    slot_erase_errors = 0
    transport_errors = 0
    misclassified: list[dict[str, Any]] = []

    for case in cases:
        cid = str(case["id"])
        lang = str(case["lang"]).lower()
        expected_route = str(case["route"])
        user_text = str(case["input"])
        expected_tools = bool(case["requires_tools"])
        expected_conf_min = int(case["expected_confidence_min_bps"])

        by_lang.setdefault(lang, {"correct": 0, "total": 0})
        by_lang[lang]["total"] += 1
        by_route[expected_route]["total"] += 1

        t0 = time.perf_counter()
        l0_dec = route_l0(user_text)
        l0_ms = (time.perf_counter() - t0) * 1000.0

        if l0_dec is not None:
            l0_cases += 1
            l0_latencies.append(l0_ms)
            decision = l0_dec
        elif dry_run:
            l1_cases += 1
            continue
        else:
            if transport is None:
                raise ValueError("transport is required when dry_run=False")
            l1_cases += 1
            if erase_slot_id is not None:
                try:
                    transport.erase_slot(erase_slot_id)
                except (SlotEraseError, OSError, http.client.HTTPException, RuntimeError, ValueError) as exc:
                    slot_erase_errors += 1
                    misclassified.append(
                        {
                            "id": cid,
                            "lang": lang,
                            "expected": expected_route,
                            "predicted": "ERROR_SLOT_ERASE",
                            "error": str(exc),
                        }
                    )
                    continue

            prompt = build_l1_prompt(prompt_template, user_text, lang, gen_nonce())
            decision = None
            case_l1_ms = 0.0

            try:
                for _attempt in range(2):
                    raw, dt_ms = transport.complete(prompt, enable_thinking=False)
                    l1_fast_latencies.append(dt_ms)
                    case_l1_ms += dt_ms
                    parsed = parse_l1_classification(raw)
                    if parsed is None:
                        parse_failures += 1
                        continue
                    if parsed["confidence_bps"] >= L1_CONFIDENCE_THRESHOLD_BPS:
                        decision = {
                            "route": parsed["route"],
                            "level": "Level1SlmFast",
                            "confidence_bps": parsed["confidence_bps"],
                            "requires_tools": bool(
                                parsed["requires_tools"] and parsed["route"] == "MCP_AGENT"
                            ),
                            "escalated_thinking": False,
                        }
                        break

                if decision is None:
                    raw, dt_ms = transport.complete(prompt, enable_thinking=True)
                    case_l1_ms += dt_ms
                    parsed = parse_l1_classification(raw)
                    if parsed is not None and parsed["confidence_bps"] >= L1_CONFIDENCE_THRESHOLD_BPS:
                        escalated_thinking += 1
                        decision = {
                            "route": parsed["route"],
                            "level": "Level1SlmEscalatedThinking",
                            "confidence_bps": parsed["confidence_bps"],
                            "requires_tools": bool(
                                parsed["requires_tools"] and parsed["route"] == "MCP_AGENT"
                            ),
                            "escalated_thinking": True,
                        }
                    else:
                        if parsed is None:
                            parse_failures += 1
                        fallback_safe += 1
                        decision = {
                            "route": "FAST_CHAT",
                            "level": "Level1FallbackSafe",
                            "confidence_bps": 0,
                            "requires_tools": False,
                            "escalated_thinking": True,
                        }
            except (OSError, http.client.HTTPException, RuntimeError, ValueError, json.JSONDecodeError) as exc:
                transport_errors += 1
                misclassified.append(
                    {
                        "id": cid,
                        "lang": lang,
                        "expected": expected_route,
                        "predicted": "ERROR_TRANSPORT",
                        "error": str(exc),
                    }
                )
                continue

            l1_case_latencies.append(case_l1_ms)

        pred_route = str(decision["route"])
        confusion[expected_route][pred_route] += 1
        if bool(decision["requires_tools"]) != expected_tools:
            requires_tools_mismatches += 1
        if int(decision["confidence_bps"]) < expected_conf_min:
            confidence_below_expected += 1

        if pred_route == expected_route:
            correct += 1
            by_lang[lang]["correct"] += 1
            by_route[expected_route]["correct"] += 1
        else:
            misclassified.append(
                {
                    "id": cid,
                    "lang": lang,
                    "expected": expected_route,
                    "predicted": pred_route,
                    "level": decision["level"],
                    "confidence_bps": decision["confidence_bps"],
                }
            )

    total = len(cases)
    accuracy = round(correct / total, 6) if not dry_run else None
    l0_stats = summarize_latencies(l0_latencies)
    l1_fast_stats = summarize_latencies(l1_fast_latencies)
    l1_case_stats = summarize_latencies(l1_case_latencies)

    failure_reasons: list[str] = []
    if not dry_run:
        if slot_erase_errors > 0:
            failure_reasons.append(f"slot_erase_errors={slot_erase_errors} (fail-closed)")
        if transport_errors > 0:
            failure_reasons.append(f"transport_errors={transport_errors} (fail-closed)")
        if accuracy is None or accuracy < min_accuracy:
            failure_reasons.append(
                f"accuracy {accuracy:.4f} < required {min_accuracy:.4f}"
                if accuracy is not None
                else "accuracy unavailable"
            )
        if l0_latencies and l0_stats["p95"] > L0_P95_MAX_MS:
            failure_reasons.append(f"L0 p95 {l0_stats['p95']:.2f}ms > {L0_P95_MAX_MS:.2f}ms")
        if l1_fast_latencies and l1_fast_stats["p95"] > l1_sla_ms:
            failure_reasons.append(
                f"L1 fast call p95 {l1_fast_stats['p95']:.2f}ms > {l1_sla_ms:.2f}ms ({profile})"
            )

    passed = len(failure_reasons) == 0

    by_lang_summary = {
        k: {
            "correct": v["correct"],
            "total": v["total"],
            "accuracy": round(v["correct"] / v["total"], 6) if v["total"] else 0.0,
        }
        for k, v in sorted(by_lang.items())
    }
    by_route_summary = {
        k: {
            "correct": v["correct"],
            "total": v["total"],
            "accuracy": round(v["correct"] / v["total"], 6) if v["total"] else 0.0,
        }
        for k, v in by_route.items()
    }

    return {
        "schema_version": 1,
        "profile": profile,
        "dry_run": dry_run,
        "slot_erase_enabled": erase_slot_id is not None,
        "erase_slot_id": erase_slot_id,
        "passed": passed,
        "failure_reasons": failure_reasons,
        "sla": {
            "min_accuracy": min_accuracy,
            "l0_p95_max_ms": L0_P95_MAX_MS,
            "l1_p95_max_ms": l1_sla_ms,
        },
        "overall": {
            "correct": correct,
            "total": total,
            "accuracy": accuracy,
        },
        "counts": {
            "l0_cases": l0_cases,
            "l1_cases": l1_cases,
            "escalated_thinking": escalated_thinking,
            "fallback_safe": fallback_safe,
            "parse_failures": parse_failures,
            "requires_tools_mismatches": requires_tools_mismatches,
            "confidence_below_expected": confidence_below_expected,
            "slot_erase_errors": slot_erase_errors,
            "transport_errors": transport_errors,
        },
        "latency_ms": {
            "l0": l0_stats,
            "l1_fast_call": l1_fast_stats,
            "l1_case_total": l1_case_stats,
        },
        "by_lang": by_lang_summary,
        "by_route": by_route_summary,
        "confusion_matrix": confusion,
        "misclassified": misclassified,
    }


def _print_summary(report: dict[str, Any]) -> None:
    mode = "DRY-RUN" if report["dry_run"] else ("PASS" if report["passed"] else "FAIL")
    overall = report["overall"]
    counts = report["counts"]
    lat = report["latency_ms"]
    print(f"[router-calibration] status={mode} profile={report['profile']} total={overall['total']}")
    if not report["dry_run"]:
        print(
            f"  accuracy={overall['accuracy']:.4f} ({overall['correct']}/{overall['total']}, "
            f"min={report['sla']['min_accuracy']:.4f})"
        )
        for lang, stats in report["by_lang"].items():
            print(f"  lang[{lang}]: {stats['accuracy']:.4f} ({stats['correct']}/{stats['total']})")
        for route, stats in report["by_route"].items():
            print(f"  route[{route}]: {stats['accuracy']:.4f} ({stats['correct']}/{stats['total']})")
        print(
            f"  latency L0 p95={lat['l0']['p95']:.2f}ms (max {report['sla']['l0_p95_max_ms']:.0f}ms) | "
            f"L1 fast p95={lat['l1_fast_call']['p95']:.2f}ms (max {report['sla']['l1_p95_max_ms']:.0f}ms) | "
            f"L1 case p95={lat['l1_case_total']['p95']:.2f}ms"
        )
        print(
            f"  l0={counts['l0_cases']} l1={counts['l1_cases']} "
            f"thinking={counts['escalated_thinking']} fallback={counts['fallback_safe']} "
            f"parse_fail={counts['parse_failures']} slot_err={counts['slot_erase_errors']}"
        )
    else:
        print(
            f"  validated dataset={overall['total']} l0_matched={counts['l0_cases']} "
            f"l1_pending={counts['l1_cases']} sla_l1_p95={report['sla']['l1_p95_max_ms']:.0f}ms"
        )
    if report["failure_reasons"]:
        for reason in report["failure_reasons"]:
            print(f"  FAIL: {reason}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Nuka v5.4.0 Router L0-L1 calibration harness.")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=Path("evals/datasets/router_golden_es_en.jsonl"),
        help="Path to router_golden_es_en.jsonl",
    )
    parser.add_argument(
        "--prompt",
        type=Path,
        default=Path("prompts/router_l1.txt"),
        help="Path to pinned router_l1.txt prompt template",
    )
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8080",
        help="Strict loopback llama-server base URL (127.0.0.1 or [::1] only)",
    )
    parser.add_argument(
        "--model",
        default="qwen3.5-4b",
        help="Model preset name registered in llama-server Router Mode",
    )
    parser.add_argument(
        "--api-key-file",
        type=Path,
        default=None,
        help="Optional 0600 API key file for llama-server --api-key-file",
    )
    parser.add_argument(
        "--profile",
        choices=sorted(PROFILE_L1_P95_MS.keys()),
        default="rtx3060ti",
        help="Hardware SLA profile (rtx3060ti=150ms, 8845hs=1200ms, hub-cpu=3500ms)",
    )
    parser.add_argument(
        "--min-accuracy",
        type=float,
        default=DEFAULT_MIN_ACCURACY,
        help="Minimum overall accuracy gate (default: 0.95)",
    )
    parser.add_argument(
        "--max-l1-p95-ms",
        type=float,
        default=None,
        help="Optional override for L1 fast call p95 latency gate in ms",
    )
    parser.add_argument(
        "--slot-id",
        type=int,
        default=0,
        help="llama-server slot id to erase before each L1 case (default: 0)",
    )
    parser.add_argument(
        "--no-erase-slot",
        action="store_true",
        help="Skip POST /slots/{id}?action=erase between L1 cases (diagnostics only)",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Optional limit on number of dataset cases to run",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Per-request HTTP timeout in seconds (default: 30)",
    )
    parser.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help="Path to write JSON report (default: evals/reports/router_calibration_<profile>.json)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate dataset, prompt, and L0 rules with zero HTTP calls",
    )
    args = parser.parse_args(argv)

    validate_loopback_base_url(args.base_url)
    if not math.isfinite(args.timeout) or args.timeout <= 0.0:
        print("ERROR: --timeout must be finite and positive", file=sys.stderr)
        return 2
    if not args.no_erase_slot and args.slot_id < 0:
        print("ERROR: --slot-id must be >= 0", file=sys.stderr)
        return 2
    template = args.prompt.read_text(encoding="utf-8").strip()
    if not template or "<nonce>" not in template:
        print(f"ERROR: invalid router prompt template: {args.prompt}", file=sys.stderr)
        return 2

    cases = load_golden_dataset(args.dataset)
    if args.limit is not None:
        if args.limit <= 0:
            print("ERROR: --limit must be positive", file=sys.stderr)
            return 2
        cases = cases[: args.limit]

    transport: LlamaServerTransport | None = None
    if not args.dry_run:
        api_key = read_api_key_file(args.api_key_file) if args.api_key_file is not None else None
        transport = LlamaServerTransport(
            args.base_url,
            args.model,
            api_key=api_key,
            timeout_s=args.timeout,
        )

    report = calibrate_dataset(
        cases,
        template,
        transport,
        profile=args.profile,
        min_accuracy=args.min_accuracy,
        max_l1_p95_ms=args.max_l1_p95_ms,
        erase_slot_id=None if args.no_erase_slot else args.slot_id,
        dry_run=args.dry_run,
    )

    out_path = (
        args.report_out
        if args.report_out is not None
        else Path("evals/reports") / f"router_calibration_{args.profile}.json"
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")

    _print_summary(report)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
