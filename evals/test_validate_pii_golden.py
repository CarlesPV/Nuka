#!/usr/bin/env python3
"""Gate 1 (TDD Red) deterministic tests for evals/validate_pii_golden.py and pii_es_en_golden.jsonl."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from evals import validate_pii_golden as vpg

REAL_DATASET_PATH = REPO_ROOT / "evals" / "datasets" / "pii_es_en_golden.jsonl"


def _make_row(idx: int, lang: str, text: str | None = None, entities: list[dict] | None = None) -> dict:
    if text is None:
        text = (
            f"Caso sintetico {idx} con DNI 12345678Z y correo user{idx}@example.org."
            if lang == "es"
            else f"Synthetic case {idx} with IBAN ES9121000418450200051332 and email user{idx}@example.org."
        )
    if entities is None:
        entities = (
            [
                {"type": "DNI", "value": "12345678Z"},
                {"type": "EMAIL", "value": f"user{idx}@example.org"},
            ]
            if lang == "es"
            else [
                {"type": "IBAN", "value": "ES9121000418450200051332"},
                {"type": "EMAIL", "value": f"user{idx}@example.org"},
            ]
        )
    return {
        "id": f"pii-{lang}-{idx:03d}",
        "lang": lang,
        "text": text,
        "entities": entities,
    }


def _write_jsonl(tmp: str, name: str, rows: list[dict]) -> Path:
    path = Path(tmp) / name
    path.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")
    return path


class TestValidatePiiGolden(unittest.TestCase):
    def test_real_pii_es_en_golden_dataset_is_valid(self) -> None:
        self.assertTrue(REAL_DATASET_PATH.is_file(), f"Missing dataset: {REAL_DATASET_PATH}")
        summary = vpg.validate_dataset(REAL_DATASET_PATH)
        self.assertGreaterEqual(int(summary["total"]), 250)
        self.assertGreaterEqual(int(summary["es"]), 125)
        self.assertGreaterEqual(int(summary["en"]), 125)

    def test_valid_balanced_synthetic_dataset_passes(self) -> None:
        rows = [_make_row(i, "es") for i in range(125)] + [_make_row(i, "en") for i in range(125)]
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(tmp, "ok.jsonl", rows)
            summary = vpg.validate_dataset(path)
            self.assertEqual(summary["total"], 250)
            self.assertEqual(summary["es"], 125)
            self.assertEqual(summary["en"], 125)

    def test_rejects_fewer_than_250_rows(self) -> None:
        rows = [_make_row(i, "es") for i in range(124)] + [_make_row(i, "en") for i in range(125)]
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(tmp, "short.jsonl", rows)
            with self.assertRaises(ValueError):
                vpg.validate_dataset(path)

    def test_rejects_unbalanced_language_counts(self) -> None:
        rows = [_make_row(i, "es") for i in range(150)] + [_make_row(i, "en") for i in range(100)]
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(tmp, "unbalanced.jsonl", rows)
            with self.assertRaises(ValueError):
                vpg.validate_dataset(path)

    def test_rejects_invalid_dni_checksum(self) -> None:
        rows = [_make_row(i, "es") for i in range(125)] + [_make_row(i, "en") for i in range(125)]
        rows[0] = _make_row(
            0,
            "es",
            text="Documento invalido 12345678A.",
            entities=[{"type": "DNI", "value": "12345678A"}],
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(tmp, "bad_dni.jsonl", rows)
            with self.assertRaises(ValueError):
                vpg.validate_dataset(path)

    def test_rejects_invalid_iban_mod97_checksum(self) -> None:
        rows = [_make_row(i, "es") for i in range(125)] + [_make_row(i, "en") for i in range(125)]
        rows[125] = _make_row(
            0,
            "en",
            text="Invalid IBAN ES0021000418450200051332.",
            entities=[{"type": "IBAN", "value": "ES0021000418450200051332"}],
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(tmp, "bad_iban.jsonl", rows)
            with self.assertRaises(ValueError):
                vpg.validate_dataset(path)

    def test_rejects_missing_required_keys(self) -> None:
        for missing_key in ("id", "lang", "text", "entities"):
            rows = [_make_row(i, "es") for i in range(125)] + [_make_row(i, "en") for i in range(125)]
            del rows[0][missing_key]
            with tempfile.TemporaryDirectory() as tmp, self.subTest(missing_key=missing_key):
                path = _write_jsonl(tmp, "missing_key.jsonl", rows)
                with self.assertRaises(ValueError):
                    vpg.validate_dataset(path)

    def test_rejects_forbidden_hygiene_chars(self) -> None:
        forbidden = (
            ("em_dash", "\u2014"),
            ("en_dash", "\u2013"),
            ("check_mark", "\u2713"),
            ("emoji", "\U0001f600"),
        )
        for label, ch in forbidden:
            rows = [_make_row(i, "es") for i in range(125)] + [_make_row(i, "en") for i in range(125)]
            rows[0]["text"] = f"Texto {ch} con DNI 12345678Z."
            with tempfile.TemporaryDirectory() as tmp, self.subTest(label=label):
                path = _write_jsonl(tmp, f"hygiene_{label}.jsonl", rows)
                with self.assertRaises(ValueError):
                    vpg.validate_dataset(path)


if __name__ == "__main__":
    unittest.main()
