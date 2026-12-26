"""Gate 1 (TDD Red) unittest suite for scripts/check_openapi_diff.py.

CLI contract tested:
  - python scripts/check_openapi_diff.py --candidate <cand.json>
      Validates OpenAPI 3.1.0 security and structure invariants.
  - python scripts/check_openapi_diff.py --base <base.json> --candidate <cand.json>
      Validates invariants AND rejects breaking API changes (additive changes allowed).
  - python scripts/check_openapi_diff.py --base <base.json> --candidate <cand.json> --strict
      Validates invariants AND exact zero-drift equality between base and candidate.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

SCRIPT_PATH = Path(__file__).resolve().parent / "check_openapi_diff.py"


def _minimal_signed_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["v"],
        "properties": {"v": {"type": "integer"}},
    }


def _minimal_valid_spec() -> dict[str, Any]:
    return {
        "openapi": "3.1.0",
        "info": {"title": "Nuka API", "version": "5.4.0"},
        "paths": {
            "/healthz": {
                "get": {
                    "x-nuka-phase": "F0",
                    "x-nuka-status": "implemented",
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/HealthzResponse"}
                                }
                            },
                        }
                    },
                }
            },
            "/api/v1/rgpd/subjects/erase": {
                "post": {
                    "security": [{"bearer_paseto": []}],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["v"],
                                    "properties": {
                                        "v": {"type": "integer"},
                                        "subject_identifier_normalized": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["v", "erased_count"],
                                        "properties": {
                                            "v": {"type": "integer"},
                                            "erased_count": {"type": "integer"},
                                        },
                                    }
                                }
                            },
                        }
                    },
                }
            },
        },
        "components": {
            "securitySchemes": {
                "bearer_paseto": {"type": "http", "scheme": "bearer"},
            },
            "schemas": {
                "ProblemDetails": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["type", "title", "status", "detail", "trace_id"],
                    "properties": {
                        "type": {"type": "string"},
                        "title": {"type": "string"},
                        "status": {"type": "integer"},
                        "detail": {"type": "string"},
                        "trace_id": {"type": "string"},
                    },
                },
                "HealthzResponse": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["v", "status", "version", "sku"],
                    "properties": {
                        "v": {"type": "integer"},
                        "status": {"type": "string"},
                        "version": {"type": "string"},
                        "sku": {"type": "string"},
                    },
                },
                "DrAckRequest": _minimal_signed_schema(),
                "AuditCheckpointDto": _minimal_signed_schema(),
                "AuditSealDto": _minimal_signed_schema(),
                "AuthRefreshRequest": _minimal_signed_schema(),
                "L3ResolveRequest": _minimal_signed_schema(),
                "L3InquiryResponseRequest": _minimal_signed_schema(),
                "L3ReconcileRequest": _minimal_signed_schema(),
                "RgpdSubjectRequest": _minimal_signed_schema(),
            },
        },
    }


class TestCheckOpenApiDiff(unittest.TestCase):
    def setUp(self) -> None:
        self.assertTrue(
            SCRIPT_PATH.is_file(),
            f"Expected {SCRIPT_PATH} to exist (Gate 2 implementation missing)",
        )
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write(self, name: str, data: dict[str, Any]) -> Path:
        path = self.tmp_dir / name
        path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return path

    def _run(
        self,
        candidate: Path,
        base: Path | None = None,
        strict: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [sys.executable, str(SCRIPT_PATH), "--candidate", str(candidate)]
        if base is not None:
            cmd.extend(["--base", str(base)])
        if strict:
            cmd.append("--strict")
        return subprocess.run(cmd, capture_output=True, text=True, check=False)

    def test_strict_zero_drift_passes_on_identical_valid_docs(self) -> None:
        spec = _minimal_valid_spec()
        base = self._write("base.json", spec)
        cand = self._write("cand.json", copy.deepcopy(spec))
        res = self._run(candidate=cand, base=base, strict=True)
        self.assertEqual(res.returncode, 0, msg=res.stderr or res.stdout)

    def test_strict_drift_fails_on_modified_property(self) -> None:
        base_spec = _minimal_valid_spec()
        cand_spec = copy.deepcopy(base_spec)
        cand_spec["components"]["schemas"]["HealthzResponse"]["properties"]["extra_note"] = {
            "type": "string"
        }
        res = self._run(
            candidate=self._write("cand.json", cand_spec),
            base=self._write("base.json", base_spec),
            strict=True,
        )
        self.assertNotEqual(res.returncode, 0)

    def test_strict_drift_fails_on_modified_path(self) -> None:
        base_spec = _minimal_valid_spec()
        cand_spec = copy.deepcopy(base_spec)
        cand_spec["paths"]["/healthz-alt"] = cand_spec["paths"]["/healthz"]
        res = self._run(
            candidate=self._write("cand.json", cand_spec),
            base=self._write("base.json", base_spec),
            strict=True,
        )
        self.assertNotEqual(res.returncode, 0)

    def test_invariant_fails_on_eval_test_agent_turn_leak(self) -> None:
        spec = _minimal_valid_spec()
        spec["paths"]["/test/agent-turn"] = {"post": {"responses": {"200": {"description": "OK"}}}}
        res = self._run(candidate=self._write("bad.json", spec))
        self.assertNotEqual(res.returncode, 0)

    def test_invariant_fails_on_v1_chat_completions_leak(self) -> None:
        spec = _minimal_valid_spec()
        spec["paths"]["/v1/chat/completions"] = {
            "post": {"responses": {"200": {"description": "OK"}}}
        }
        res = self._run(candidate=self._write("bad.json", spec))
        self.assertNotEqual(res.returncode, 0)

    def test_invariant_fails_on_rgpd_subject_path_parameter(self) -> None:
        spec = _minimal_valid_spec()
        spec["paths"]["/api/v1/rgpd/subjects/{hmac}"] = {
            "post": {"responses": {"200": {"description": "OK"}}}
        }
        res = self._run(candidate=self._write("bad.json", spec))
        self.assertNotEqual(res.returncode, 0)

    def test_invariant_fails_on_non_3_1_0_openapi_version(self) -> None:
        spec = _minimal_valid_spec()
        spec["openapi"] = "3.0.3"
        res = self._run(candidate=self._write("bad.json", spec))
        self.assertNotEqual(res.returncode, 0)

    def test_invariant_fails_when_problem_details_missing(self) -> None:
        spec = _minimal_valid_spec()
        del spec["components"]["schemas"]["ProblemDetails"]
        res = self._run(candidate=self._write("bad.json", spec))
        self.assertNotEqual(res.returncode, 0)

    def test_non_breaking_additive_changes_pass(self) -> None:
        base_spec = _minimal_valid_spec()
        cand_spec = copy.deepcopy(base_spec)
        cand_spec["components"]["schemas"]["HealthzResponse"]["properties"]["uptime_secs"] = {
            "type": "integer"
        }
        cand_spec["paths"]["/api/v1/capabilities"] = {
            "get": {
                "security": [{"bearer_paseto": []}],
                "responses": {"200": {"description": "OK"}},
            }
        }
        res = self._run(
            candidate=self._write("cand.json", cand_spec),
            base=self._write("base.json", base_spec),
            strict=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr or res.stdout)

    def test_breaking_fails_on_removed_path(self) -> None:
        base_spec = _minimal_valid_spec()
        cand_spec = copy.deepcopy(base_spec)
        del cand_spec["paths"]["/api/v1/rgpd/subjects/erase"]
        res = self._run(
            candidate=self._write("cand.json", cand_spec),
            base=self._write("base.json", base_spec),
        )
        self.assertNotEqual(res.returncode, 0)

    def test_breaking_fails_on_removed_http_method(self) -> None:
        base_spec = _minimal_valid_spec()
        base_spec["paths"]["/healthz"]["head"] = {"responses": {"200": {"description": "OK"}}}
        cand_spec = copy.deepcopy(base_spec)
        del cand_spec["paths"]["/healthz"]["head"]
        res = self._run(
            candidate=self._write("cand.json", cand_spec),
            base=self._write("base.json", base_spec),
        )
        self.assertNotEqual(res.returncode, 0)

    def test_breaking_fails_on_added_required_request_property(self) -> None:
        base_spec = _minimal_valid_spec()
        cand_spec = copy.deepcopy(base_spec)
        req_schema = cand_spec["paths"]["/api/v1/rgpd/subjects/erase"]["post"]["requestBody"][
            "content"
        ]["application/json"]["schema"]
        req_schema["required"].append("reason")
        req_schema["properties"]["reason"] = {"type": "string"}
        res = self._run(
            candidate=self._write("cand.json", cand_spec),
            base=self._write("base.json", base_spec),
        )
        self.assertNotEqual(res.returncode, 0)

    def test_breaking_fails_on_removed_response_property(self) -> None:
        base_spec = _minimal_valid_spec()
        cand_spec = copy.deepcopy(base_spec)
        del cand_spec["components"]["schemas"]["HealthzResponse"]["properties"]["sku"]
        cand_spec["components"]["schemas"]["HealthzResponse"]["required"].remove("sku")
        res = self._run(
            candidate=self._write("cand.json", cand_spec),
            base=self._write("base.json", base_spec),
        )
        self.assertNotEqual(res.returncode, 0)

    def test_breaking_fails_on_changed_property_type(self) -> None:
        base_spec = _minimal_valid_spec()
        cand_spec = copy.deepcopy(base_spec)
        cand_spec["components"]["schemas"]["HealthzResponse"]["properties"]["v"]["type"] = "string"
        res = self._run(
            candidate=self._write("cand.json", cand_spec),
            base=self._write("base.json", base_spec),
        )
        self.assertNotEqual(res.returncode, 0)

    def test_breaking_fails_on_removed_200_response_code(self) -> None:
        base_spec = _minimal_valid_spec()
        cand_spec = copy.deepcopy(base_spec)
        del cand_spec["paths"]["/healthz"]["get"]["responses"]["200"]
        cand_spec["paths"]["/healthz"]["get"]["responses"]["204"] = {"description": "No Content"}
        res = self._run(
            candidate=self._write("cand.json", cand_spec),
            base=self._write("base.json", base_spec),
        )
        self.assertNotEqual(res.returncode, 0)

    def test_invariant_fails_on_dropped_bearer_paseto_auth(self) -> None:
        spec = _minimal_valid_spec()
        del spec["paths"]["/api/v1/rgpd/subjects/erase"]["post"]["security"]
        res = self._run(candidate=self._write("bad.json", spec))
        self.assertNotEqual(res.returncode, 0)

    def test_invariant_fails_on_optional_empty_security_bypass(self) -> None:
        spec = _minimal_valid_spec()
        spec["paths"]["/api/v1/rgpd/subjects/erase"]["post"]["security"].append({})
        res = self._run(candidate=self._write("bad.json", spec))
        self.assertNotEqual(res.returncode, 0)

    def test_invariant_fails_on_missing_additional_properties_false(self) -> None:
        spec = _minimal_valid_spec()
        del spec["components"]["schemas"]["HealthzResponse"]["additionalProperties"]
        res = self._run(candidate=self._write("bad.json", spec))
        self.assertNotEqual(res.returncode, 0)

    def test_invariant_fails_on_missing_signed_schema(self) -> None:
        spec = _minimal_valid_spec()
        del spec["components"]["schemas"]["DrAckRequest"]
        res = self._run(candidate=self._write("bad.json", spec))
        self.assertNotEqual(res.returncode, 0)

    def test_invariant_fails_on_nan_json_constant(self) -> None:
        raw = json.dumps(_minimal_valid_spec())[:-1] + ', "x-bad": NaN}'
        path = self.tmp_dir / "nan.json"
        path.write_text(raw, encoding="utf-8")
        res = self._run(candidate=path)
        self.assertNotEqual(res.returncode, 0)

    def test_invariant_fails_on_normalized_forbidden_paths(self) -> None:
        for bad_path in ("//TEST/agent-turn", "/Test", "/V1//chat/completions"):
            spec = _minimal_valid_spec()
            spec["paths"][bad_path] = {"post": {"responses": {"200": {"description": "OK"}}}}
            res = self._run(candidate=self._write("bad.json", spec))
            self.assertNotEqual(res.returncode, 0, msg=f"Should reject {bad_path}")

    def test_breaking_fails_on_removed_or_new_required_parameter(self) -> None:
        base_spec = _minimal_valid_spec()
        base_spec["paths"]["/healthz"]["get"]["parameters"] = [
            {"name": "cursor", "in": "query", "required": False, "schema": {"type": "string"}}
        ]
        cand_removed = copy.deepcopy(base_spec)
        del cand_removed["paths"]["/healthz"]["get"]["parameters"]
        res1 = self._run(
            candidate=self._write("cand1.json", cand_removed),
            base=self._write("base1.json", base_spec),
        )
        self.assertNotEqual(res1.returncode, 0)

        cand_new_req = copy.deepcopy(base_spec)
        cand_new_req["paths"]["/healthz"]["get"]["parameters"].append(
            {"name": "must", "in": "query", "required": True, "schema": {"type": "string"}}
        )
        res2 = self._run(
            candidate=self._write("cand2.json", cand_new_req),
            base=self._write("base2.json", base_spec),
        )
        self.assertNotEqual(res2.returncode, 0)

    def test_breaking_fails_on_removed_media_type(self) -> None:
        base_spec = _minimal_valid_spec()
        cand_spec = copy.deepcopy(base_spec)
        cand_spec["paths"]["/healthz"]["get"]["responses"]["200"]["content"] = {
            "text/plain": {"schema": {"type": "string"}}
        }
        res = self._run(
            candidate=self._write("cand.json", cand_spec),
            base=self._write("base.json", base_spec),
        )
        self.assertNotEqual(res.returncode, 0)

    def test_breaking_fails_on_base_untyped_to_candidate_typed(self) -> None:
        base_spec = _minimal_valid_spec()
        base_spec["components"]["schemas"]["HealthzResponse"]["properties"]["v"] = {}
        cand_spec = copy.deepcopy(base_spec)
        cand_spec["components"]["schemas"]["HealthzResponse"]["properties"]["v"] = {
            "type": "integer"
        }
        res = self._run(
            candidate=self._write("cand.json", cand_spec),
            base=self._write("base.json", base_spec),
        )
        self.assertNotEqual(res.returncode, 0)

    def test_breaking_fails_on_excessive_recursion_depth(self) -> None:
        node: dict[str, Any] = {"type": "string"}
        for _ in range(20):
            node = {"type": "object", "properties": {"nested": node}}
        base_spec = _minimal_valid_spec()
        base_spec["paths"]["/healthz"]["get"]["responses"]["200"]["content"][
            "application/json"
        ]["schema"] = node
        cand_spec = copy.deepcopy(base_spec)
        res = self._run(
            candidate=self._write("cand.json", cand_spec),
            base=self._write("base.json", base_spec),
        )
        self.assertNotEqual(res.returncode, 0)

    def test_breaking_fails_on_enum_and_oneof_changes(self) -> None:
        base_spec = _minimal_valid_spec()
        base_spec["components"]["schemas"]["HealthzResponse"]["properties"]["status"] = {
            "type": "string",
            "enum": ["ok"],
        }
        cand_spec = copy.deepcopy(base_spec)
        cand_spec["components"]["schemas"]["HealthzResponse"]["properties"]["status"] = {
            "type": "string",
            "enum": ["ok", "degraded"],
        }
        res = self._run(
            candidate=self._write("cand.json", cand_spec),
            base=self._write("base.json", base_spec),
        )
        self.assertNotEqual(res.returncode, 0)

        base_oneof = _minimal_valid_spec()
        base_oneof["paths"]["/api/v1/rgpd/subjects/erase"]["post"]["requestBody"]["content"][
            "application/json"
        ]["schema"] = {"oneOf": [{"type": "object"}, {"type": "string"}]}
        cand_oneof = copy.deepcopy(base_oneof)
        cand_oneof["paths"]["/api/v1/rgpd/subjects/erase"]["post"]["requestBody"]["content"][
            "application/json"
        ]["schema"] = {"oneOf": [{"type": "object"}]}
        res2 = self._run(
            candidate=self._write("cand2.json", cand_oneof),
            base=self._write("base2.json", base_oneof),
        )
        self.assertNotEqual(res2.returncode, 0)


if __name__ == "__main__":
    unittest.main()
