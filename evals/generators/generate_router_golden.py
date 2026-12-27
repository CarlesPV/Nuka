"""Dev-only synthetic router golden dataset generator (`GEMINI_API_KEY` env-only).

Strictly isolated under `evals/generators/` per `docs/guides/google_ai_pro_workflow.md`
Playbook B. Never invoked by CI, `evals/.venv`, or production code.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from evals.generators.validate_router_golden import (
    CASES_PER_CELL,
    EXPECTED_TOTAL,
    LANGS,
    ROUTES,
    validate_dataset,
)

MAX_REQUESTS = 12
MAX_OUTPUT_TOKENS = 4096
DEFAULT_MODEL = "gemini-2.5-flash"
DEFAULT_OUTPUT = Path("evals/datasets/router_golden_es_en.jsonl")


def _cell_response_schema() -> dict[str, object]:
    return {
        "type": "ARRAY",
        "items": {
            "type": "OBJECT",
            "properties": {
                "input": {"type": "STRING"},
                "requires_tools": {"type": "BOOLEAN"},
                "expected_confidence_min_bps": {"type": "INTEGER"},
            },
            "required": ["input", "requires_tools", "expected_confidence_min_bps"],
        },
    }


ROUTE_GUIDELINES: dict[str, str] = {
    "DETERMINISTIC": (
        "Exact slash commands (/help, /fork, /status, /clear), current time/date queries, "
        "pure arithmetic, unit conversions, or simple local triggers needing zero LLM synthesis. "
        "Do NOT include general knowledge questions or tool actions. requires_tools MUST be false."
    ),
    "FAST_CHAT": (
        "Everyday concise Q&A, short drafting, grammar fixes, translation, or brief summaries "
        "requiring no tools and no deep multi-step reasoning. "
        "Do NOT include slash commands, attachments/OCR, external lookups, or complex architecture trade-offs. "
        "requires_tools MUST be false."
    ),
    "DEEP_REASONING": (
        "Complex multi-step planning, software architecture or code debugging, trade-off comparisons, "
        "formal logic/math proofs, or deep analytical synthesis. "
        "Do NOT include trivial one-line Q&A or external tool lookups. requires_tools MUST be false."
    ),
    "MULTIMODAL_SPECIALIST": (
        "Explicit requests to inspect or extract data from images, screenshots, photos, scanned PDFs/OCR, "
        "visual diagrams, or audio/voice recordings. "
        "Do NOT include pure text chat without visual/audio media. requires_tools MUST be false."
    ),
    "MCP_AGENT": (
        "Explicit requests to search the web, read/create calendar events, check/draft emails or Jira tickets, "
        "query external APIs, or control smart-home devices via tools. "
        "Do NOT include offline pure Q&A or local math. requires_tools MUST be true."
    ),
}


def _build_cell_prompt(lang: str, route: str, count: int) -> str:
    language_name = "Spanish" if lang == "es" else "English"
    guideline = ROUTE_GUIDELINES[route]
    expected_tools = "true" if route == "MCP_AGENT" else "false"
    return (
        f"Generate {count} diverse, realistic, 100% synthetic user requests in {language_name} "
        f"that unambiguously belong to Nuka route `{route}`.\n"
        f"Target route definition: {guideline}\n"
        "Constraints:\n"
        "- Cover varied natural phrasings (short, medium, formal, casual) including 1-2 realistic "
        "hard-negative phrasings that still unmistakably belong to this route.\n"
        "- Zero real personal data, real emails, real phones, real IDs, or secrets.\n"
        "- If a synthetic email address is needed, ONLY use RFC 2606 domains "
        "(example.com, example.org, example.net, example.es).\n"
        "- Use plain ASCII punctuation only (no em-dash, en-dash, check marks, or emojis).\n"
        "- Every `input` must be unique (case/whitespace normalized) and concise (1-2 sentences).\n"
        f"- Set `requires_tools` to {expected_tools} for all items in `{route}`.\n"
        "- Set `expected_confidence_min_bps` as an integer between 7000 and 9500."
    )


def _print_plan(output_path: Path, model: str) -> None:
    cell_count = len(LANGS) * len(ROUTES)
    print(
        f"DRY-RUN PLAN: {cell_count} cells x {CASES_PER_CELL} cases = {EXPECTED_TOTAL} total cases\n"
        f"  MAX_REQUESTS={MAX_REQUESTS} (planned requests: {cell_count})\n"
        f"  MAX_OUTPUT_TOKENS={MAX_OUTPUT_TOKENS}\n"
        f"  model={model}\n"
        f"  output={output_path}\n"
        "  network_calls=0"
    )


def generate(output_path: Path, model: str) -> int:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        sys.stderr.write(
            "ERROR: GEMINI_API_KEY environment variable is required (use --dry-run for 0-network plan).\n"
        )
        return 1

    try:
        from google import genai
        from google.genai import types
    except ImportError:
        sys.stderr.write(
            "ERROR: optional dependency `google-genai` is not installed in this isolated generator env.\n"
        )
        return 1

    client = genai.Client(api_key=api_key)
    request_count = 0
    cases: list[dict[str, object]] = []
    idx = 1

    for lang in LANGS:
        for route in ROUTES:
            request_count += 1
            if request_count > MAX_REQUESTS:
                sys.stderr.write(f"ERROR: exceeded MAX_REQUESTS={MAX_REQUESTS}\n")
                return 1
            response = client.models.generate_content(
                model=model,
                contents=_build_cell_prompt(lang, route, CASES_PER_CELL),
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema=_cell_response_schema(),
                    max_output_tokens=MAX_OUTPUT_TOKENS,
                ),
            )
            items = json.loads(response.text or "[]")
            if not isinstance(items, list) or len(items) != CASES_PER_CELL:
                sys.stderr.write(
                    f"ERROR: cell ({lang}, {route}) returned {len(items) if isinstance(items, list) else 'invalid'} "
                    f"items (expected {CASES_PER_CELL})\n"
                )
                return 1
            for item in items:
                cases.append(
                    {
                        "id": f"rg-{idx:03d}",
                        "lang": lang,
                        "route": route,
                        "input": item["input"],
                        "requires_tools": bool(item["requires_tools"]),
                        "expected_confidence_min_bps": int(item["expected_confidence_min_bps"]),
                    }
                )
                idx += 1

    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=output_path.parent,
            prefix=".router_golden_",
            suffix=".jsonl",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            for case in cases:
                tmp.write(json.dumps(case, ensure_ascii=False) + "\n")

        summary = validate_dataset(tmp_path)
        tmp_path.replace(output_path)
        tmp_path = None
    except ValueError as exc:
        sys.stderr.write(f"FAIL: generated dataset failed deterministic validation: {exc}\n")
        return 1
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
    print(f"PASS: wrote {summary['total']} validated cases to {output_path} ({request_count} requests).")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="Print generation plan with 0 network calls.")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    if args.dry_run:
        _print_plan(args.output, args.model)
        return 0
    return generate(args.output, args.model)


if __name__ == "__main__":
    raise SystemExit(main())
