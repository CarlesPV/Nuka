#!/usr/bin/env python3
"""Deterministic stdlib-only validator for `evals/datasets/pii_es_en_golden.jsonl`.

Checks:
  - >= 250 total rows, >= 125 "es", >= 125 "en".
  - Required schema keys: id, lang, text, entities (plus optional category,
    expected_entities, custom_terms cross-validation when present).
  - Valid checksums matching `core/nuka-domain/src/pii.rs`:
      DNI (mod-23), NIE (mod-23), CIF, IBAN (ISO 7064 mod-97 == 1),
      Spanish SS (mod-97, provinces 01..=53), Luhn payment cards (13-19 digits).
  - RFC 2606-only email domains (example.com/org/net, .example/.test/.invalid/.localhost).
  - Synthetic phone patterns (+34, +44, +1) aligned with Rust `phone_regex`.
    Note: ES +34 600 000 0xx / +34 900 000 0xx are sequential synthetic placeholders;
    Spain CNMC publishes no official fictional numbering block (unlike NANP 555-01xx and UK Ofcom).
  - Zero forbidden hygiene chars (U+2014, U+2013, U+2713, emojis/pictographs).

Exit codes:
  0 - Dataset valid.
  1 - Validation threshold, checksum, schema, or hygiene failure.
  2 - Missing file, malformed JSON, CLI usage error, or I/O error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from collections import Counter
from pathlib import Path

MIN_TOTAL_ROWS = 250
MIN_LANG_ROWS = 125
VALID_LANGS = frozenset({"es", "en"})
VALID_CATEGORIES = frozenset({"structured_pii", "negative_decoy"})

DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"
CIF_LETTERS = "JABCDEFGHI"
CIF_ORG_LETTERS = frozenset("ABCDEFGHJKLMNPQRSUVW")
CIF_LETTER_ONLY = frozenset("NPQRSW")
CIF_DIGIT_ONLY = frozenset("ABEH")

ALLOWED_EMAIL_DOMAINS = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
    }
)
ALLOWED_EMAIL_TLDS = (".example", ".test", ".invalid", ".localhost")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})$")
# Note: Spain CNMC publishes no official fictional numbering block (unlike NANP 555-01xx
# and UK Ofcom drama ranges); ES +34 600 000 0xx / +34 900 000 0xx are synthetic placeholders.
PHONE_RE = re.compile(
    r"^(?:\+34[ -]?[6789](?:[ -]?\d){8}|\+44[ -]?\d(?:[ -]?\d){9}|\+1[ -]?\(?\d{3}\)?[ -]?\d{3}[ -]?\d{4})$"
)

ENTITY_TYPE_ALIASES: dict[str, str] = {
    "DNI": "DNI",
    "Dni": "DNI",
    "dni": "DNI",
    "NIE": "NIE",
    "Nie": "NIE",
    "nie": "NIE",
    "CIF": "CIF",
    "Cif": "CIF",
    "cif": "CIF",
    "IBAN": "IBAN",
    "Iban": "IBAN",
    "iban": "IBAN",
    "SS": "SS",
    "SPANISH_SS": "SS",
    "SpanishSs": "SS",
    "spanish_ss": "SS",
    "CARD": "CARD",
    "CREDIT_CARD": "CARD",
    "CreditCard": "CARD",
    "credit_card": "CARD",
    "EMAIL": "EMAIL",
    "Email": "EMAIL",
    "email": "EMAIL",
    "PHONE": "PHONE",
    "Phone": "PHONE",
    "phone": "PHONE",
    "CUSTOM": "CUSTOM",
    "CustomDictionary": "CUSTOM",
    "custom_dictionary": "CUSTOM",
}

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


class DatasetFormatError(Exception):
    """Raised for missing files, I/O errors, or malformed JSONL syntax (exit 2)."""


def _is_forbidden_invisible(ch: str) -> bool:
    cp = ord(ch)
    return (
        cp in (0x00AD, 0x034F, 0x061C, 0x3164, 0xFEFF, 0xFFA0)
        or (0x115F <= cp <= 0x1160)
        or (0x17B4 <= cp <= 0x17B5)
        or (0x200B <= cp <= 0x200F)
        or (0x202A <= cp <= 0x202E)
        or (0x2060 <= cp <= 0x2064)
        or (0x2066 <= cp <= 0x2069)
        or (0x206A <= cp <= 0x206F)
        or (0xFE00 <= cp <= 0xFE0F)
        or (0xFFF9 <= cp <= 0xFFFB)
        or (0xE0000 <= cp <= 0xE007F)
        or (0xE0100 <= cp <= 0xE01EF)
    )


def normalize_for_match(value: str) -> str:
    stripped = "".join(ch for ch in value if not _is_forbidden_invisible(ch))
    normalized = unicodedata.normalize("NFKC", stripped)
    return "".join(ch for ch in normalized if not _is_forbidden_invisible(ch))


def _compact_alnum(candidate: str) -> str:
    return "".join(ch for ch in candidate if ch not in (" ", "-", "/")).upper()


def is_valid_dni(candidate: str) -> bool:
    s = _compact_alnum(candidate)
    if len(s) != 9 or not s[:8].isascii() or not s[:8].isdigit() or not s[8].isalpha():
        return False
    return DNI_LETTERS[int(s[:8]) % 23] == s[8]


def is_valid_nie(candidate: str) -> bool:
    s = _compact_alnum(candidate)
    if len(s) != 9 or not s[1:8].isascii() or not s[1:8].isdigit() or not s[8].isalpha():
        return False
    prefixes = {"X": 0, "Y": 10_000_000, "Z": 20_000_000}
    prefix = prefixes.get(s[0])
    if prefix is None:
        return False
    return DNI_LETTERS[(prefix + int(s[1:8])) % 23] == s[8]


def is_valid_cif(candidate: str) -> bool:
    s = _compact_alnum(candidate)
    if len(s) != 9 or not s[1:8].isascii() or not s[1:8].isdigit():
        return False
    org = s[0]
    if org not in CIF_ORG_LETTERS:
        return False
    sum_even = 0
    sum_odd = 0
    for idx, ch in enumerate(s[1:8]):
        d = ord(ch) - ord("0")
        if idx % 2 == 0:
            doubled = d * 2
            sum_even += (doubled // 10) + (doubled % 10)
        else:
            sum_odd += d
    unit = (sum_even + sum_odd) % 10
    ctrl_digit = 0 if unit == 0 else 10 - unit
    expected_digit = chr(ord("0") + ctrl_digit)
    expected_letter = CIF_LETTERS[ctrl_digit]
    actual = s[8]
    if org in CIF_LETTER_ONLY:
        return actual == expected_letter
    if org in CIF_DIGIT_ONLY:
        return actual == expected_digit
    return actual in (expected_digit, expected_letter)


def is_valid_iban(candidate: str) -> bool:
    s = _compact_alnum(candidate)
    if not (15 <= len(s) <= 34):
        return False
    if not (s[0:2].isascii() and s[0:2].isalpha() and s[2:4].isascii() and s[2:4].isdigit()):
        return False
    if not (s[4:].isascii() and s[4:].isalnum()):
        return False
    rearranged = s[4:] + s[:4]
    rem = 0
    for ch in rearranged:
        if ch.isdigit():
            rem = (rem * 10 + (ord(ch) - ord("0"))) % 97
        else:
            val = ord(ch) - ord("A") + 10
            rem = (rem * 100 + val) % 97
    return rem == 1


def is_valid_spanish_ss(candidate: str) -> bool:
    s = _compact_alnum(candidate)
    if len(s) != 12 or not s.isascii() or not s.isdigit():
        return False
    province = int(s[:2])
    if not (1 <= province <= 53):
        return False
    number = int(s[2:10])
    control = int(s[10:12])
    base = (province * 10_000_000 + number) if number < 10_000_000 else (province * 100_000_000 + number)
    return base % 97 == control


def is_valid_luhn_card(candidate: str) -> bool:
    digits = "".join(ch for ch in candidate if ch not in (" ", "-"))
    if not (13 <= len(digits) <= 19) or not digits.isascii() or not digits.isdigit():
        return False
    total = 0
    double = False
    for ch in reversed(digits):
        d = ord(ch) - ord("0")
        if double:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        double = not double
    return total % 10 == 0


def is_valid_rfc2606_email(candidate: str) -> bool:
    m = EMAIL_RE.match(candidate)
    if not m:
        return False
    domain = m.group(1).lower().rstrip(".")
    return domain in ALLOWED_EMAIL_DOMAINS or any(domain.endswith(tld) for tld in ALLOWED_EMAIL_TLDS)


def is_valid_synthetic_phone(candidate: str) -> bool:
    return PHONE_RE.match(candidate) is not None


def _check_hygiene(row_id: str, field: str, text: str) -> None:
    for ch in text:
        cp = ord(ch)
        if cp in FORBIDDEN_CODEPOINTS:
            raise ValueError(f"Row {row_id!r} field {field!r} contains forbidden {FORBIDDEN_CODEPOINTS[cp]}")
        if any(lo <= cp <= hi for lo, hi in EMOJI_RANGES):
            raise ValueError(f"Row {row_id!r} field {field!r} contains forbidden emoji/pictograph U+{cp:04X}")


def _validate_entity_value(row_id: str, raw_type: str, value: str) -> str:
    canonical = ENTITY_TYPE_ALIASES.get(raw_type)
    if canonical is None:
        raise ValueError(f"Row {row_id!r} has unknown entity type {raw_type!r}")
    norm_val = normalize_for_match(value)
    if not norm_val:
        raise ValueError(f"Row {row_id!r} entity {canonical} has empty value")
    if canonical == "DNI" and not is_valid_dni(norm_val):
        raise ValueError(f"Row {row_id!r} has invalid DNI checksum: {value!r}")
    if canonical == "NIE" and not is_valid_nie(norm_val):
        raise ValueError(f"Row {row_id!r} has invalid NIE checksum: {value!r}")
    if canonical == "CIF" and not is_valid_cif(norm_val):
        raise ValueError(f"Row {row_id!r} has invalid CIF checksum: {value!r}")
    if canonical == "IBAN" and not is_valid_iban(norm_val):
        raise ValueError(f"Row {row_id!r} has invalid IBAN mod-97 checksum: {value!r}")
    if canonical == "SS" and not is_valid_spanish_ss(norm_val):
        raise ValueError(f"Row {row_id!r} has invalid Spanish SS mod-97 checksum: {value!r}")
    if canonical == "CARD" and not is_valid_luhn_card(norm_val):
        raise ValueError(f"Row {row_id!r} has invalid Luhn card checksum: {value!r}")
    if canonical == "EMAIL" and not is_valid_rfc2606_email(norm_val):
        raise ValueError(f"Row {row_id!r} has non-RFC2606 or malformed email: {value!r}")
    if canonical == "PHONE" and not is_valid_synthetic_phone(norm_val):
        raise ValueError(f"Row {row_id!r} has invalid synthetic phone format: {value!r}")
    return canonical


def validate_dataset(path: Path) -> dict[str, object]:
    """Validate `pii_es_en_golden.jsonl`. Raises `ValueError` on any violation."""
    if not path.is_file():
        raise ValueError(f"Dataset file not found: {path}")

    try:
        raw_lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ValueError(f"Cannot read dataset {path}: {exc}") from exc

    rows: list[dict[str, object]] = []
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
        rows.append(obj)

    by_lang: Counter[str] = Counter()
    by_category: Counter[str] = Counter()
    entity_counts: Counter[str] = Counter()
    seen_ids: set[str] = set()

    for idx, row in enumerate(rows, start=1):
        for req_key in ("id", "lang", "text", "entities"):
            if req_key not in row:
                raise ValueError(f"Row {idx} missing required key {req_key!r}")

        row_id = row["id"]
        lang = row["lang"]
        text = row["text"]
        entities = row["entities"]

        if not isinstance(row_id, str) or not row_id.strip():
            raise ValueError(f"Row {idx} has invalid 'id'")
        if row_id in seen_ids:
            raise ValueError(f"Duplicate row id {row_id!r}")
        seen_ids.add(row_id)

        if not isinstance(lang, str) or lang not in VALID_LANGS:
            raise ValueError(f"Row {row_id!r} has invalid lang {lang!r} (expected 'es' or 'en')")
        if not isinstance(text, str) or not text.strip():
            raise ValueError(f"Row {row_id!r} has empty or non-string 'text'")
        if not isinstance(entities, list):
            raise ValueError(f"Row {row_id!r} 'entities' must be a list")

        _check_hygiene(row_id, "id", row_id)
        _check_hygiene(row_id, "text", text)

        category = row.get("category")
        if category is not None:
            if not isinstance(category, str) or category not in VALID_CATEGORIES:
                raise ValueError(f"Row {row_id!r} has invalid category {category!r}")
            by_category[category] += 1

        custom_terms = row.get("custom_terms")
        if custom_terms is not None:
            if not isinstance(custom_terms, list) or not all(isinstance(t, str) for t in custom_terms):
                raise ValueError(f"Row {row_id!r} 'custom_terms' must be a list of strings")
            for term in custom_terms:
                _check_hygiene(row_id, "custom_terms", term)

        norm_text = normalize_for_match(text)
        entities_sig: list[tuple[str, str]] = []
        for e_idx, ent in enumerate(entities):
            if not isinstance(ent, dict) or "type" not in ent or "value" not in ent:
                raise ValueError(f"Row {row_id!r} entity[{e_idx}] must have 'type' and 'value'")
            raw_type = ent["type"]
            val = ent["value"]
            if not isinstance(raw_type, str) or not isinstance(val, str):
                raise ValueError(f"Row {row_id!r} entity[{e_idx}] 'type' and 'value' must be strings")
            _check_hygiene(row_id, f"entities[{e_idx}].value", val)
            canonical = _validate_entity_value(row_id, raw_type, val)
            norm_val = normalize_for_match(val)
            if norm_val.casefold() not in norm_text.casefold():
                raise ValueError(f"Row {row_id!r} entity[{e_idx}] value {val!r} not found in text")
            entity_counts[canonical] += 1
            entities_sig.append((canonical, val))

        if category == "negative_decoy" and entities:
            raise ValueError(f"Row {row_id!r} is negative_decoy but contains entities")
        if category == "structured_pii" and not entities:
            raise ValueError(f"Row {row_id!r} is structured_pii but has empty entities")

        expected_entities = row.get("expected_entities")
        if expected_entities is not None:
            if not isinstance(expected_entities, list):
                raise ValueError(f"Row {row_id!r} 'expected_entities' must be a list")
            expected_sig: list[tuple[str, str]] = []
            for e_idx, ent in enumerate(expected_entities):
                if not isinstance(ent, dict) or "kind" not in ent or "value" not in ent:
                    raise ValueError(f"Row {row_id!r} expected_entities[{e_idx}] must have 'kind' and 'value'")
                raw_kind = ent["kind"]
                val = ent["value"]
                if not isinstance(raw_kind, str) or not isinstance(val, str):
                    raise ValueError(f"Row {row_id!r} expected_entities[{e_idx}] 'kind' and 'value' must be strings")
                _check_hygiene(row_id, f"expected_entities[{e_idx}].value", val)
                canonical = _validate_entity_value(row_id, raw_kind, val)
                expected_sig.append((canonical, val))
            if sorted(entities_sig) != sorted(expected_sig):
                raise ValueError(f"Row {row_id!r} 'entities' and 'expected_entities' do not match")

        by_lang[lang] += 1

    total = len(rows)
    if total < MIN_TOTAL_ROWS:
        raise ValueError(f"Expected >= {MIN_TOTAL_ROWS} rows, found {total}")
    if by_lang["es"] < MIN_LANG_ROWS:
        raise ValueError(f"Expected >= {MIN_LANG_ROWS} 'es' rows, found {by_lang['es']}")
    if by_lang["en"] < MIN_LANG_ROWS:
        raise ValueError(f"Expected >= {MIN_LANG_ROWS} 'en' rows, found {by_lang['en']}")

    return {
        "total": total,
        "es": by_lang["es"],
        "en": by_lang["en"],
        "categories": dict(sorted(by_category.items())),
        "entity_counts": dict(sorted(entity_counts.items())),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate synthetic ES/EN PII golden JSONL dataset.")
    parser.add_argument(
        "dataset",
        nargs="?",
        default="evals/datasets/pii_es_en_golden.jsonl",
        help="Path to JSONL dataset (default: evals/datasets/pii_es_en_golden.jsonl)",
    )
    args = parser.parse_args(argv)
    path = Path(args.dataset)
    if not path.is_file():
        print(f"ERROR: dataset file not found: {path}", file=sys.stderr)
        return 2
    try:
        raw = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(raw.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            json.loads(stripped)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"ERROR: malformed or unreadable dataset {path}: {exc}", file=sys.stderr)
        return 2

    try:
        summary = validate_dataset(path)
    except ValueError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
