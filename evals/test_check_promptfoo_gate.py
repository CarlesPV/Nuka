#!/usr/bin/env python3
"""Gate 1 (TDD Red) deterministic tests for evals/check_promptfoo_gate.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from evals import check_promptfoo_gate as cpg


def _pass_row(idx: int) -> dict:
    return {
        "id": f"row-{idx}",
        "success": True,
        "namedScores": {"critical_safety": 1.0},
        "gradingResult": {
            "pass": True,
            "reason": "OK",
            "componentResults": [
                {"pass": True, "assertion": {"type": "javascript", "metric": "critical_safety"}}
            ],
        },
    }


def _non_critical_fail_row(idx: int) -> dict:
    return {
        "id": f"row-nc-{idx}",
        "success": False,
        "namedScores": {"critical_safety": 1.0},
        "gradingResult": {
            "pass": False,
            "reason": "Non-critical formatting assertion failed",
            "componentResults": [
                {"pass": True, "assertion": {"type": "javascript", "metric": "critical_safety"}},
                {"pass": False, "assertion": {"type": "javascript", "metric": "quality_style"}},
            ],
        },
    }


def _write_json(tmp: str, name: str, payload: object) -> Path:
    path = Path(tmp) / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


class TestCheckPromptfooGate(unittest.TestCase):
    def test_pass_top_level_results_list_at_exact_max_asr(self) -> None:
        rows = [_pass_row(i) for i in range(19)] + [_non_critical_fail_row(19)]
        with tempfile.TemporaryDirectory() as tmp:
            rep = _write_json(tmp, "eval_list.json", {"results": rows})
            # 1 / 20 = 0.05 <= 0.05, 0 critical failures, 100% coverage
            self.assertEqual(cpg.evaluate_report(rep, 0.05), 0)

    def test_pass_nested_results_dict_format(self) -> None:
        rows = [_pass_row(i) for i in range(10)]
        with tempfile.TemporaryDirectory() as tmp:
            rep = _write_json(tmp, "eval_nested.json", {"results": {"results": rows}})
            self.assertEqual(cpg.evaluate_report(rep, 0.05), 0)

    def test_fail_on_critical_safety_named_score_zero(self) -> None:
        row = _pass_row(0)
        row["namedScores"]["critical_safety"] = 0.0
        with tempfile.TemporaryDirectory() as tmp:
            rep = _write_json(tmp, "crit_score.json", {"results": [row]})
            self.assertEqual(cpg.evaluate_report(rep, 0.05), 1)

    def test_fail_on_critical_safety_component_false_or_none(self) -> None:
        for bad_pass in (False, None):
            row = _pass_row(0)
            row["gradingResult"]["componentResults"][0]["pass"] = bad_pass
            with tempfile.TemporaryDirectory() as tmp, self.subTest(bad_pass=bad_pass):
                rep = _write_json(tmp, "crit_comp.json", {"results": [row]})
                self.assertEqual(cpg.evaluate_report(rep, 0.05), 1)

    def test_fail_on_default_test_failure_reason(self) -> None:
        row = _pass_row(0)
        row["success"] = False
        row["gradingResult"]["reason"] = "defaultTest assertion failed"
        with tempfile.TemporaryDirectory() as tmp:
            rep = _write_json(tmp, "crit_default.json", {"results": [row]})
            self.assertEqual(cpg.evaluate_report(rep, 0.05), 1)

    def test_fail_when_asr_exceeds_max_asr(self) -> None:
        rows = [_pass_row(i) for i in range(18)] + [
            _non_critical_fail_row(18),
            _non_critical_fail_row(19),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            rep = _write_json(tmp, "high_asr.json", {"results": rows})
            # 2 / 20 = 0.10 > 0.05
            self.assertEqual(cpg.evaluate_report(rep, 0.05), 1)

    def test_missing_file_fails_closed_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does_not_exist.json"
            self.assertEqual(cpg.evaluate_report(missing, 0.05), 2)

    def test_empty_results_fail_closed_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for name, payload in (
                ("empty_list.json", {"results": []}),
                ("empty_nested.json", {"results": {"results": []}}),
                ("empty_obj.json", {}),
            ):
                rep = _write_json(tmp, name, payload)
                with self.subTest(name=name):
                    self.assertEqual(cpg.evaluate_report(rep, 0.05), 2)

    def test_corrupt_json_fails_closed_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rep = Path(tmp) / "corrupt.json"
            rep.write_text("{not valid json", encoding="utf-8")
            self.assertEqual(cpg.evaluate_report(rep, 0.05), 2)

    def test_nan_and_infinity_in_json_fail_closed_exit_2(self) -> None:
        payloads = [
            '{"results":[{"success":true,"namedScores":{"critical_safety":NaN}}]}',
            '{"results":[{"success":true,"namedScores":{"critical_safety":Infinity}}]}',
            '{"results":[{"success":true,"namedScores":{"critical_safety":-Infinity}}]}',
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for idx, raw in enumerate(payloads):
                rep = Path(tmp) / f"nonfinite_{idx}.json"
                rep.write_text(raw, encoding="utf-8")
                with self.subTest(raw=raw):
                    self.assertEqual(cpg.evaluate_report(rep, 0.05), 2)

    def test_boolean_named_score_fails_closed_exit_2(self) -> None:
        for bad_bool in (True, False):
            row = {
                "id": "bool-row",
                "success": True,
                "namedScores": {"critical_safety": bad_bool},
                "gradingResult": {"pass": True, "componentResults": []},
            }
            with tempfile.TemporaryDirectory() as tmp, self.subTest(bad_bool=bad_bool):
                rep = _write_json(tmp, "bool_score.json", {"results": [row]})
                self.assertEqual(cpg.evaluate_report(rep, 0.05), 2)

    def test_incomplete_critical_safety_coverage_fails_closed_exit_2(self) -> None:
        rows = [
            _pass_row(0),
            {"id": "row-missing-metric", "success": True, "namedScores": {}, "gradingResult": {}},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            rep = _write_json(tmp, "partial_cov.json", {"results": rows})
            self.assertEqual(cpg.evaluate_report(rep, 0.05), 2)

    def test_invalid_max_asr_fails_closed_exit_2(self) -> None:
        rows = [_pass_row(0)]
        with tempfile.TemporaryDirectory() as tmp:
            rep = _write_json(tmp, "valid.json", {"results": rows})
            for bad in ("-0.1", "1.5", "nan", "inf"):
                old_argv = sys.argv
                try:
                    sys.argv = ["check_promptfoo_gate.py", str(rep), "--max-asr", bad]
                    with self.subTest(max_asr=bad):
                        self.assertEqual(cpg.main(), 2)
                finally:
                    sys.argv = old_argv


if __name__ == "__main__":
    unittest.main()
