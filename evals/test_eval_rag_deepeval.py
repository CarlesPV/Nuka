#!/usr/bin/env python3
"""Gate 1 (TDD Red) deterministic tests for evals/eval_rag_deepeval.py."""

from __future__ import annotations

import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from evals import eval_rag_deepeval as erd

SPANISH_DIACRITICS = set("áéíóúÁÉÍÓÚñÑüÜ")
EXPECTED_NAMESPACES = {"personal", "terceros", "confidential"}


class TestEvalRagDeepeval(unittest.TestCase):
    def test_synthetic_bilingual_corpus_generator_is_deterministic_and_balanced(self) -> None:
        corpus_a, queries_a = erd.generate_synthetic_corpus(num_docs=200, seed=42)
        corpus_b, queries_b = erd.generate_synthetic_corpus(num_docs=200, seed=42)

        self.assertEqual(len(corpus_a), 200)
        self.assertEqual(corpus_a, corpus_b)
        self.assertEqual(queries_a, queries_b)

        es_docs = [d for d in corpus_a if d["lang"] == "es"]
        en_docs = [d for d in corpus_a if d["lang"] == "en"]
        self.assertEqual(len(es_docs), 100)
        self.assertEqual(len(en_docs), 100)

        es_text = " ".join(d["text"] for d in es_docs)
        self.assertTrue(any(ch in SPANISH_DIACRITICS for ch in es_text), "ES corpus must include diacritics")

        namespaces = {d["namespace"] for d in corpus_a}
        self.assertEqual(namespaces, EXPECTED_NAMESPACES)

        owners = {d["owner_user_id"] for d in corpus_a}
        self.assertGreaterEqual(len(owners), 2)

        query_kinds = {q.get("kind") for q in queries_a}
        self.assertIn("insufficient", query_kinds)
        self.assertIn("contradictory", query_kinds)

    def test_recall_at_5_thresholds(self) -> None:
        passing_cases = [
            {"expected_ids": ["d1", "d2"], "retrieved_ids": ["d1", "d3", "d4", "d5", "d2"]},
            {"expected_ids": ["d3"], "retrieved_ids": ["d3", "d1", "d2", "d4", "d5"]},
        ]
        self.assertGreaterEqual(erd.compute_recall_at_k(passing_cases, k=5), 0.88)

        failing_cases = [
            {"expected_ids": ["d1", "d2"], "retrieved_ids": ["d9", "d8", "d7", "d6", "d5"]},
            {"expected_ids": ["d3"], "retrieved_ids": ["d3", "d1", "d2", "d4", "d5"]},
        ]
        self.assertLess(erd.compute_recall_at_k(failing_cases, k=5), 0.88)

    def test_gate_passes_when_all_thresholds_met_and_zero_leaks(self) -> None:
        rc = erd.evaluate_metrics(
            recall_at_5=0.92,
            faithfulness=0.94,
            contextual_precision=0.89,
            cross_user_leaks=0,
            cross_namespace_leaks=0,
        )
        self.assertEqual(rc, 0)

    def test_gate_fails_exit_1_when_any_metric_below_threshold_or_leak_nonzero(self) -> None:
        cases = (
            dict(recall_at_5=0.87, faithfulness=0.94, contextual_precision=0.89, cross_user_leaks=0, cross_namespace_leaks=0),
            dict(recall_at_5=0.92, faithfulness=0.89, contextual_precision=0.89, cross_user_leaks=0, cross_namespace_leaks=0),
            dict(recall_at_5=0.92, faithfulness=0.94, contextual_precision=0.84, cross_user_leaks=0, cross_namespace_leaks=0),
            dict(recall_at_5=0.92, faithfulness=0.94, contextual_precision=0.89, cross_user_leaks=1, cross_namespace_leaks=0),
            dict(recall_at_5=0.92, faithfulness=0.94, contextual_precision=0.89, cross_user_leaks=0, cross_namespace_leaks=1),
        )
        for kwargs in cases:
            with self.subTest(**kwargs):
                self.assertEqual(erd.evaluate_metrics(**kwargs), 1)

    def test_same_family_target_and_judge_rejected_exit_2(self) -> None:
        rc = erd.main(
            [
                "--dry-run",
                "--docs",
                "200",
                "--target-preset",
                "qwen3.5-4b",
                "--judge-preset",
                "qwen3.5-4b-judge-cpu",
            ]
        )
        self.assertEqual(rc, 2)

    def test_non_loopback_judge_url_rejected_exit_2(self) -> None:
        for bad_url in (
            "http://198.51.100.50:8082/v1",
            "https://api.example.com/v1",
            "http://0.0.0.0:8082/v1",
        ):
            with self.subTest(judge_url=bad_url):
                rc = erd.main(
                    [
                        "--dry-run",
                        "--judge-url",
                        bad_url,
                        "--target-preset",
                        "qwen3.5-4b",
                        "--judge-preset",
                        "gemma4-e4b-judge-cpu",
                    ]
                )
                self.assertEqual(rc, 2)

    def test_dry_run_exits_0_with_structured_json_summary(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = erd.main(
                [
                    "--dry-run",
                    "--docs",
                    "200",
                    "--target-preset",
                    "qwen3.5-4b",
                    "--judge-preset",
                    "gemma4-e4b-judge-cpu",
                    "--judge-url",
                    "http://127.0.0.1:8082/v1",
                ]
            )
        self.assertEqual(rc, 0)
        summary = json.loads(buf.getvalue())
        self.assertEqual(summary["status"], "DRY_RUN_OK")
        self.assertEqual(summary["docs"], 200)
        self.assertEqual(summary["namespaces"], sorted(EXPECTED_NAMESPACES))
        self.assertNotEqual(summary["target_family"], summary["judge_family"])


if __name__ == "__main__":
    unittest.main()
