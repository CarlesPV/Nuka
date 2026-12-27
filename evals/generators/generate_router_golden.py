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

MAX_REQUESTS = 15
MAX_OUTPUT_TOKENS = 16384
DEFAULT_MODEL = "gemini-helium"
DEFAULT_THINKING_LEVEL = "high"
ALLOWED_THINKING_LEVELS = ("minimal", "low", "medium", "high", "xhigh")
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


def _build_cell_prompt(
    lang: str,
    route: str,
    count: int,
    existing_same_route: list[str] | None = None,
    retry_reason: str | None = None,
) -> str:
    language_name = "Spanish" if lang == "es" else "English"
    guideline = ROUTE_GUIDELINES[route]
    expected_tools = "true" if route == "MCP_AGENT" else "false"
    parts = [
        f"Generate {count} diverse, realistic, 100% synthetic user requests in {language_name} "
        f"that unambiguously belong to Nuka route `{route}`.",
        f"Target route definition: {guideline}",
        "Constraints:",
        "- Cover varied natural phrasings (short, medium, formal, casual) including 1-2 realistic "
        "hard-negative phrasings that still unmistakably belong to this route.",
        "- If using slash commands (e.g. /help, /status, /fork, /clear), vary them with distinct arguments "
        "or context across languages so NO input string is identical to another.",
        "- Zero real personal data, real emails, real phones, real IDs, or secrets.",
        "- If a synthetic email address is needed, ONLY use RFC 2606 domains "
        "(example.com, example.org, example.net, example.es).",
        "- Use plain ASCII punctuation only (no em-dash, en-dash, check marks, or emojis).",
        "- Every `input` must be unique (case/whitespace normalized) and concise (1-2 sentences).",
        f"- Set `requires_tools` to {expected_tools} for all items in `{route}`.",
        "- Set `expected_confidence_min_bps` as an integer between 7000 and 9500.",
    ]
    if existing_same_route:
        joined = "\n".join(f"  - {text}" for text in existing_same_route)
        parts.append(
            "Do NOT reuse or duplicate any of these already-used inputs (case/whitespace insensitive):\n"
            f"{joined}"
        )
    if retry_reason:
        parts.append(f"Previous attempt failed validation ({retry_reason}). Fix it strictly.")
    return "\n".join(parts)


def _print_plan(output_path: Path, model: str, thinking_level: str) -> None:
    cell_count = len(LANGS) * len(ROUTES)
    print(
        f"DRY-RUN PLAN: {cell_count} cells x {CASES_PER_CELL} cases = {EXPECTED_TOTAL} total cases\n"
        f"  MAX_REQUESTS={MAX_REQUESTS} (planned requests: {cell_count})\n"
        f"  MAX_OUTPUT_TOKENS={MAX_OUTPUT_TOKENS}\n"
        f"  model={model}\n"
        f"  thinking_level={thinking_level}\n"
        f"  output={output_path}\n"
        "  network_calls=0"
    )


def _norm_input(text: str) -> str:
    return " ".join(text.split()).lower()


def generate(output_path: Path, model: str, thinking_level: str) -> int:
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
    seen_inputs: set[str] = set()
    by_route_inputs: dict[str, list[str]] = {r: [] for r in ROUTES}
    idx = 1
    total_cells = len(LANGS) * len(ROUTES)
    cell_num = 0

    for lang in LANGS:
        for route in ROUTES:
            cell_num += 1
            retry_reason: str | None = None
            cell_cases: list[dict[str, object]] | None = None
            cell_norm_seen: list[str] = []

            for attempt in range(1, 3):
                request_count += 1
                if request_count > MAX_REQUESTS:
                    sys.stderr.write(f"ERROR: exceeded MAX_REQUESTS={MAX_REQUESTS}\n")
                    return 1
                print(
                    f"[{cell_num}/{total_cells}] Generating ({lang}, {route}) "
                    f"[attempt {attempt}, req {request_count}/{MAX_REQUESTS}]...",
                    flush=True,
                )
                gen_config = types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema=_cell_response_schema(),
                    max_output_tokens=MAX_OUTPUT_TOKENS,
                    thinking_config=types.ThinkingConfig(
                        thinking_level=thinking_level,
                        include_thoughts=False,
                    ),
                )
                response = client.models.generate_content(
                    model=model,
                    contents=_build_cell_prompt(
                        lang,
                        route,
                        CASES_PER_CELL,
                        existing_same_route=by_route_inputs[route] or None,
                        retry_reason=retry_reason,
                    ),
                    config=gen_config,
                )
                try:
                    items = json.loads(response.text or "[]")
                except json.JSONDecodeError as exc:
                    retry_reason = f"invalid JSON: {exc}"
                    continue

                if not isinstance(items, list) or len(items) != CASES_PER_CELL:
                    got = len(items) if isinstance(items, list) else "invalid"
                    retry_reason = f"returned {got} items (expected {CASES_PER_CELL})"
                    continue

                parsed: list[dict[str, object]] = []
                local_seen: set[str] = set()
                local_norms: list[str] = []
                error_msg: str | None = None
                for item in items:
                    if not isinstance(item, dict):
                        error_msg = "non-object item"
                        break
                    raw_text = item.get("input")
                    if not isinstance(raw_text, str) or not raw_text.strip():
                        error_msg = "missing non-empty string 'input'"
                        break
                    norm = _norm_input(raw_text)
                    if norm in seen_inputs or norm in local_seen:
                        error_msg = f"duplicate input {raw_text!r}"
                        break
                    raw_req_tools = item.get("requires_tools")
                    if not isinstance(raw_req_tools, bool):
                        error_msg = "field 'requires_tools' must be bool"
                        break
                    expected_tools = route == "MCP_AGENT"
                    if raw_req_tools != expected_tools:
                        error_msg = f"requires_tools must be {expected_tools} for {route}"
                        break
                    raw_conf = item.get("expected_confidence_min_bps")
                    if isinstance(raw_conf, bool) or not isinstance(raw_conf, int) or not (0 <= raw_conf <= 10000):
                        error_msg = "field 'expected_confidence_min_bps' must be int in 0..10000"
                        break
                    local_seen.add(norm)
                    local_norms.append(norm)
                    parsed.append(
                        {
                            "lang": lang,
                            "route": route,
                            "input": raw_text,
                            "requires_tools": raw_req_tools,
                            "expected_confidence_min_bps": raw_conf,
                        }
                    )

                if error_msg is not None:
                    retry_reason = error_msg
                    print(f"  WARN: retrying ({lang}, {route}): {error_msg}", flush=True)
                    continue

                cell_cases = parsed
                cell_norm_seen = local_norms
                break

            if cell_cases is None:
                sys.stderr.write(
                    f"ERROR: cell ({lang}, {route}) failed after retries: {retry_reason}\n"
                )
                return 1

            for entry, norm in zip(cell_cases, cell_norm_seen):
                seen_inputs.add(norm)
                by_route_inputs[route].append(str(entry["input"]))
                cases.append({"id": f"rg-{idx:03d}", **entry})
                idx += 1
            print(f"  OK ({lang}, {route}): {len(cell_cases)} unique cases", flush=True)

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
    parser.add_argument(
        "--thinking-level",
        default=DEFAULT_THINKING_LEVEL,
        choices=ALLOWED_THINKING_LEVELS,
        help="Gemini thinking_level (recommended: high for maximum accuracy and clean hard negatives).",
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    if args.dry_run:
        _print_plan(args.output, args.model, args.thinking_level)
        return 0
    return generate(args.output, args.model, args.thinking_level)


if __name__ == "__main__":
    raise SystemExit(main())
