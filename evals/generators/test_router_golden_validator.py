"""Gate 1 (TDD Red) unittest suite for router golden dataset validator & generator.

Stdlib-only, zero network calls.
Expected canonical contract:
- `evals.generators.validate_router_golden.validate_dataset(path: Path)`:
  validates balanced 150-case JSONL (75 es, 75 en; 30 per route; 15 per (lang, route) cell).
  Raises ValueError on any violation; returns cleanly on valid dataset.
- `python -m evals.generators.generate_router_golden`:
  - exits non-zero when GEMINI_API_KEY is missing without --dry-run
  - exits 0 with --dry-run (0 network calls), reporting 10 cells x 15 cases = 150 and MAX_REQUESTS.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from evals.generators.validate_router_golden import validate_dataset

ROUTES = (
    "DETERMINISTIC",
    "FAST_CHAT",
    "DEEP_REASONING",
    "MULTIMODAL_SPECIALIST",
    "MCP_AGENT",
)
LANGS = ("es", "en")


def make_balanced_cases() -> list[dict]:
    cases: list[dict] = []
    idx = 1
    for lang in LANGS:
        for route in ROUTES:
            for cell_i in range(1, 16):
                cases.append(
                    {
                        "id": f"rg-{idx:03d}",
                        "lang": lang,
                        "route": route,
                        "input": f"Synthetic {lang} {route.lower()} sample case {cell_i} user@example.org",
                        "requires_tools": route == "MCP_AGENT",
                        "expected_confidence_min_bps": 7000,
                    }
                )
                idx += 1
    return cases


def write_jsonl(path: Path, cases: list[dict]) -> None:
    lines = [json.dumps(item, ensure_ascii=False) for item in cases]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class TestRouterGoldenValidator(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_valid_balanced_150_case_dataset_passes(self) -> None:
        path = self.tmp_dir / "valid.jsonl"
        write_jsonl(path, make_balanced_cases())
        result = validate_dataset(path)
        self.assertIsNotNone(result)

    def test_rejects_fewer_than_150_cases(self) -> None:
        cases = make_balanced_cases()[:-1]
        path = self.tmp_dir / "short.jsonl"
        write_jsonl(path, cases)
        with self.assertRaises(ValueError):
            validate_dataset(path)

    def test_rejects_imbalanced_language(self) -> None:
        cases = make_balanced_cases()
        cases[0]["lang"] = "en"
        path = self.tmp_dir / "imbalanced_lang.jsonl"
        write_jsonl(path, cases)
        with self.assertRaises(ValueError):
            validate_dataset(path)

    def test_rejects_imbalanced_route(self) -> None:
        cases = make_balanced_cases()
        cases[0]["route"] = "FAST_CHAT"
        path = self.tmp_dir / "imbalanced_route.jsonl"
        write_jsonl(path, cases)
        with self.assertRaises(ValueError):
            validate_dataset(path)

    def test_rejects_imbalanced_cell(self) -> None:
        # Preserve totals (75 es, 75 en; 30 per route) while breaking (lang, route) cells
        cases = make_balanced_cases()
        es_det = next(c for c in cases if c["lang"] == "es" and c["route"] == "DETERMINISTIC")
        en_fast = next(c for c in cases if c["lang"] == "en" and c["route"] == "FAST_CHAT")
        es_det["route"] = "FAST_CHAT"
        en_fast["route"] = "DETERMINISTIC"
        path = self.tmp_dir / "imbalanced_cell.jsonl"
        write_jsonl(path, cases)
        with self.assertRaises(ValueError):
            validate_dataset(path)

    def test_rejects_unknown_route(self) -> None:
        cases = make_balanced_cases()
        cases[0]["route"] = "MAGIC_ROUTE"
        path = self.tmp_dir / "unknown_route.jsonl"
        write_jsonl(path, cases)
        with self.assertRaises(ValueError):
            validate_dataset(path)

    def test_rejects_duplicate_id_and_duplicate_input(self) -> None:
        dup_id = make_balanced_cases()
        dup_id[1]["id"] = dup_id[0]["id"]
        path_id = self.tmp_dir / "dup_id.jsonl"
        write_jsonl(path_id, dup_id)
        with self.assertRaises(ValueError):
            validate_dataset(path_id)

        dup_input = make_balanced_cases()
        dup_input[1]["input"] = dup_input[0]["input"]
        path_input = self.tmp_dir / "dup_input.jsonl"
        write_jsonl(path_input, dup_input)
        with self.assertRaises(ValueError):
            validate_dataset(path_input)

    def test_rejects_forbidden_hygiene_characters(self) -> None:
        bad_chars = (
            ("em_dash", "\u2014"),
            ("en_dash", "\u2013"),
            ("check_mark", "\u2713"),
            ("emoji", "\U0001F600"),
        )
        for label, ch in bad_chars:
            with self.subTest(char=label):
                cases = make_balanced_cases()
                cases[0]["input"] = f"Bad hygiene {ch} synthetic text"
                path = self.tmp_dir / f"bad_{label}.jsonl"
                write_jsonl(path, cases)
                with self.assertRaises(ValueError):
                    validate_dataset(path)

    def test_rejects_mismatched_requires_tools(self) -> None:
        cases = make_balanced_cases()
        non_mcp = next(c for c in cases if c["route"] != "MCP_AGENT")
        non_mcp["requires_tools"] = True
        path_non_mcp = self.tmp_dir / "bad_requires_tools_non_mcp.jsonl"
        write_jsonl(path_non_mcp, cases)
        with self.assertRaises(ValueError):
            validate_dataset(path_non_mcp)

        cases_mcp = make_balanced_cases()
        mcp_case = next(c for c in cases_mcp if c["route"] == "MCP_AGENT")
        mcp_case["requires_tools"] = False
        path_mcp = self.tmp_dir / "bad_requires_tools_mcp.jsonl"
        write_jsonl(path_mcp, cases_mcp)
        with self.assertRaises(ValueError):
            validate_dataset(path_mcp)

    def test_rejects_non_rfc2606_email_domain(self) -> None:
        cases = make_balanced_cases()
        non_reserved = "fake.person@" + "gmail" + ".com"
        cases[0]["input"] = f"Send synthetic note to {non_reserved} please"
        path = self.tmp_dir / "real_email_domain.jsonl"
        write_jsonl(path, cases)
        with self.assertRaises(ValueError):
            validate_dataset(path)


class TestRouterGoldenGeneratorCli(unittest.TestCase):
    def _clean_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env.pop("GEMINI_API_KEY", None)
        return env

    def test_fails_closed_when_gemini_api_key_missing(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "evals.generators.generate_router_golden"],
            capture_output=True,
            text=True,
            env=self._clean_env(),
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        combined = proc.stdout + proc.stderr
        self.assertIn("GEMINI_API_KEY", combined)

    def test_dry_run_succeeds_without_network_and_reports_plan_and_guardrail(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "evals.generators.generate_router_golden", "--dry-run"],
            capture_output=True,
            text=True,
            env=self._clean_env(),
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        output = proc.stdout + proc.stderr
        self.assertIn("10", output)
        self.assertIn("15", output)
        self.assertIn("150", output)
        self.assertIn("MAX_REQUESTS", output)


if __name__ == "__main__":
    unittest.main()
