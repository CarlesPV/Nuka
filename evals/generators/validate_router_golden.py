"""Deterministic stdlib-only validator for `evals/datasets/router_golden_es_en.jsonl`.

Zero network calls. Raises `ValueError` on any schema, balance, hygiene, or PII violation.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

LANGS = ("es", "en")
ROUTES = (
    "DETERMINISTIC",
    "FAST_CHAT",
    "DEEP_REASONING",
    "MULTIMODAL_SPECIALIST",
    "MCP_AGENT",
)
CASES_PER_CELL = 15
EXPECTED_TOTAL = len(LANGS) * len(ROUTES) * CASES_PER_CELL  # 150
EXPECTED_PER_LANG = len(ROUTES) * CASES_PER_CELL  # 75
EXPECTED_PER_ROUTE = len(LANGS) * CASES_PER_CELL  # 30

ALLOWED_EMAIL_DOMAINS = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "example.es",
    }
)
ALLOWED_EMAIL_TLDS = (".example", ".test", ".invalid", ".localhost")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")

FORBIDDEN_CODEPOINTS = {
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


def _check_hygiene(case_id: str, text: str) -> None:
    for ch in text:
        cp = ord(ch)
        if cp in FORBIDDEN_CODEPOINTS:
            raise ValueError(
                f"Case {case_id!r} contains forbidden {FORBIDDEN_CODEPOINTS[cp]}"
            )
        if any(lo <= cp <= hi for lo, hi in EMOJI_RANGES):
            raise ValueError(
                f"Case {case_id!r} contains forbidden emoji/pictograph U+{cp:04X}"
            )


def _check_email_domains(case_id: str, text: str) -> None:
    for match in EMAIL_RE.finditer(text):
        domain = match.group(1).lower().rstrip(".")
        if domain in ALLOWED_EMAIL_DOMAINS:
            continue
        if any(domain.endswith(tld) for tld in ALLOWED_EMAIL_TLDS):
            continue
        raise ValueError(
            f"Case {case_id!r} uses non-RFC2606 email domain {domain!r}; "
            "use example.com/example.org/example.net/example.es"
        )


def validate_dataset(path: Path) -> dict[str, object]:
    """Validate a balanced 150-case ES/EN router golden JSONL file.

    Returns a summary dictionary on success; raises `ValueError` on any violation.
    """
    if not path.is_file():
        raise ValueError(f"Dataset file not found: {path}")

    raw_lines = path.read_text(encoding="utf-8").splitlines()
    cases: list[dict[str, object]] = []
    for lineno, line in enumerate(raw_lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON on line {lineno}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"Line {lineno} must be a JSON object")
        cases.append(obj)

    if len(cases) != EXPECTED_TOTAL:
        raise ValueError(
            f"Expected exactly {EXPECTED_TOTAL} cases, found {len(cases)}"
        )

    seen_ids: set[str] = set()
    seen_inputs: set[str] = set()
    by_lang: Counter[str] = Counter()
    by_route: Counter[str] = Counter()
    by_cell: Counter[tuple[str, str]] = Counter()

    for idx, case in enumerate(cases, start=1):
        case_id = case.get("id")
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError(f"Case #{idx} missing non-empty string 'id'")
        if case_id in seen_ids:
            raise ValueError(f"Duplicate case id: {case_id!r}")
        seen_ids.add(case_id)

        lang = case.get("lang")
        if lang not in LANGS:
            raise ValueError(f"Case {case_id!r} has invalid lang {lang!r}")

        route = case.get("route")
        if route not in ROUTES:
            raise ValueError(f"Case {case_id!r} has unknown route {route!r}")

        text = case.get("input")
        if not isinstance(text, str) or not text.strip():
            raise ValueError(f"Case {case_id!r} missing non-empty string 'input'")
        norm_input = " ".join(text.split()).lower()
        if norm_input in seen_inputs:
            raise ValueError(f"Duplicate case input detected at {case_id!r}")
        seen_inputs.add(norm_input)

        requires_tools = case.get("requires_tools")
        if not isinstance(requires_tools, bool):
            raise ValueError(f"Case {case_id!r} field 'requires_tools' must be boolean")
        if requires_tools != (route == "MCP_AGENT"):
            raise ValueError(
                f"Case {case_id!r} field 'requires_tools' ({requires_tools}) must be "
                f"{route == 'MCP_AGENT'} for route {route!r}"
            )

        conf = case.get("expected_confidence_min_bps")
        if isinstance(conf, bool) or not isinstance(conf, int) or not (0 <= conf <= 10000):
            raise ValueError(
                f"Case {case_id!r} field 'expected_confidence_min_bps' must be int in 0..10000"
            )

        _check_hygiene(case_id, case_id)
        _check_hygiene(case_id, text)
        _check_email_domains(case_id, text)

        by_lang[str(lang)] += 1
        by_route[str(route)] += 1
        by_cell[(str(lang), str(route))] += 1

    for lang in LANGS:
        if by_lang[lang] != EXPECTED_PER_LANG:
            raise ValueError(
                f"Language imbalance for {lang!r}: expected {EXPECTED_PER_LANG}, got {by_lang[lang]}"
            )

    for route in ROUTES:
        if by_route[route] != EXPECTED_PER_ROUTE:
            raise ValueError(
                f"Route imbalance for {route!r}: expected {EXPECTED_PER_ROUTE}, got {by_route[route]}"
            )

    for lang in LANGS:
        for route in ROUTES:
            count = by_cell[(lang, route)]
            if count != CASES_PER_CELL:
                raise ValueError(
                    f"Cell imbalance for ({lang!r}, {route!r}): "
                    f"expected {CASES_PER_CELL}, got {count}"
                )

    return {
        "total": len(cases),
        "by_lang": dict(sorted(by_lang.items())),
        "by_route": dict(sorted(by_route.items())),
        "by_cell": {f"{l}:{r}": c for (l, r), c in sorted(by_cell.items())},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "path",
        type=Path,
        nargs="?",
        default=Path("evals/datasets/router_golden_es_en.jsonl"),
    )
    args = parser.parse_args(argv)
    try:
        summary = validate_dataset(args.path)
    except ValueError as exc:
        sys.stderr.write(f"FAIL: {exc}\n")
        return 1
    print(f"PASS: {args.path} validated ({summary['total']} balanced cases).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
