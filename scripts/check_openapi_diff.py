#!/usr/bin/env python3
"""OpenAPI 3.1.0 invariant validator, breaking-change diff gate, and strict drift check.

Pure Python 3 standard library only (zero external dependencies).

CLI usage:
  python3 scripts/check_openapi_diff.py --candidate <cand.json>
  python3 scripts/check_openapi_diff.py --base <base.json> --candidate <cand.json>
  python3 scripts/check_openapi_diff.py --base <base.json> --candidate <cand.json> --strict
  python3 scripts/check_openapi_diff.py --base <base.json> --candidate <cand.json> --oasdiff
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

HTTP_METHODS: frozenset[str] = frozenset(
    {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
)

REQUIRED_PROBLEM_DETAILS_FIELDS: frozenset[str] = frozenset(
    {"type", "title", "status", "detail", "trace_id"}
)

VALID_NUKA_PHASES: frozenset[str] = frozenset(
    {"F0", "F1A", "F1B", "F1C", "F1D", "F2", "F3", "F4.0", "F4.x"}
)

VALID_NUKA_STATUSES: frozenset[str] = frozenset({"implemented", "planned", "deprecated"})

SIGNED_SCHEMAS: tuple[str, ...] = (
    "DrAckRequest",
    "AuditCheckpointDto",
    "AuditSealDto",
    "AuthRefreshRequest",
    "L3ResolveRequest",
    "L3InquiryResponseRequest",
    "L3ReconcileRequest",
    "RgpdSubjectRequest",
)

UNAUTHENTICATED_API_V1_ALLOWLIST: frozenset[tuple[str, str]] = frozenset(
    {
        ("post", "/api/v1/devices/pair"),
        ("post", "/api/v1/devices/{id}/confirm-sas"),
        ("post", "/api/v1/auth/refresh"),
        ("get", "/api/v1/ws"),
    }
)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant forbidden: {token}")


def _load_json(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw, parse_constant=_reject_json_constant)
    if not isinstance(data, dict):
        raise TypeError(f"{path}: root OpenAPI document must be a JSON object")
    return data


def _canonical_json(data: dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _canonical_value(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _normalize_path(path: str) -> str:
    return re.sub(r"/+", "/", path.strip().lower())


def _resolve_ref(
    spec: dict[str, Any],
    schema: dict[str, Any],
    seen: set[str] | None = None,
) -> dict[str, Any]:
    visited = seen if seen is not None else set()
    current = schema
    while isinstance(current, dict) and "$ref" in current:
        ref = current["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/components/schemas/"):
            return current
        name = ref.removeprefix("#/components/schemas/")
        if name in visited:
            return current
        visited.add(name)
        components = spec.get("components")
        if not isinstance(components, dict):
            return current
        schemas = components.get("schemas")
        if not isinstance(schemas, dict):
            return current
        target = schemas.get(name)
        if not isinstance(target, dict):
            return current
        current = target
    return current


def _normalize_types(schema: dict[str, Any]) -> set[str]:
    raw = schema.get("type")
    if isinstance(raw, str):
        return {raw}
    if isinstance(raw, list):
        return {entry for entry in raw if isinstance(entry, str)}
    return set()


def _collect_float_hits(
    schemas: dict[str, Any],
    node: Any,
    path: str,
    visited: set[str],
    hits: list[str],
) -> None:
    if isinstance(node, dict):
        types = _normalize_types(node)
        if "number" in types:
            hits.append(f"{path}: type includes number")
        fmt = node.get("format")
        if isinstance(fmt, str) and fmt in {"float", "double"}:
            hits.append(f"{path}: format={fmt}")
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/components/schemas/"):
            name = ref.removeprefix("#/components/schemas/")
            if name not in visited:
                visited.add(name)
                target = schemas.get(name)
                if isinstance(target, dict):
                    _collect_float_hits(
                        schemas,
                        target,
                        f"{path}->$ref({name})",
                        visited,
                        hits,
                    )
        for key, value in node.items():
            _collect_float_hits(schemas, value, f"{path}.{key}", visited, hits)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _collect_float_hits(schemas, item, f"{path}[{idx}]", visited, hits)


def validate_invariants(
    spec: dict[str, Any],
    *,
    require_phase_annotations: bool = False,
) -> list[str]:
    errors: list[str] = []

    if spec.get("openapi") != "3.1.0":
        errors.append(f"Expected openapi == '3.1.0', found {spec.get('openapi')!r}")

    info = spec.get("info")
    if not isinstance(info, dict) or info.get("version") != "5.4.0":
        found_version = info.get("version") if isinstance(info, dict) else None
        errors.append(f"Expected info.version == '5.4.0', found {found_version!r}")

    components = spec.get("components")
    schemas = components.get("schemas") if isinstance(components, dict) else None
    if not isinstance(schemas, dict):
        errors.append("Missing components.schemas object")
        schemas = {}

    problem = schemas.get("ProblemDetails")
    if not isinstance(problem, dict):
        errors.append("Missing components.schemas.ProblemDetails")
    else:
        props = problem.get("properties")
        req = problem.get("required")
        prop_keys = set(props.keys()) if isinstance(props, dict) else set()
        req_keys = {k for k in req if isinstance(k, str)} if isinstance(req, list) else set()
        missing_props = REQUIRED_PROBLEM_DETAILS_FIELDS - prop_keys
        missing_req = REQUIRED_PROBLEM_DETAILS_FIELDS - req_keys
        if missing_props:
            errors.append(f"ProblemDetails missing properties: {sorted(missing_props)}")
        if missing_req:
            errors.append(f"ProblemDetails missing required fields: {sorted(missing_req)}")

    sec_schemes = components.get("securitySchemes") if isinstance(components, dict) else None
    if not isinstance(sec_schemes, dict) or "bearer_paseto" not in sec_schemes:
        errors.append("Missing components.securitySchemes.bearer_paseto")
    else:
        paseto = sec_schemes["bearer_paseto"]
        if not isinstance(paseto, dict) or paseto.get("type") != "http" or paseto.get("scheme") != "bearer":
            errors.append("components.securitySchemes.bearer_paseto must be http/bearer")

    paths = spec.get("paths")
    if not isinstance(paths, dict):
        errors.append("Missing paths object")
        return errors

    for schema_name, schema_def in schemas.items():
        if not isinstance(schema_def, dict):
            continue
        types = _normalize_types(schema_def)
        if "object" in types or "properties" in schema_def:
            if schema_def.get("additionalProperties") is not False:
                errors.append(
                    f"Schema {schema_name} must declare additionalProperties: false"
                )

    for path, path_item in paths.items():
        if not isinstance(path, str) or not isinstance(path_item, dict):
            errors.append(f"Invalid path entry: {path!r}")
            continue

        norm_path = _normalize_path(path)
        if norm_path == "/test" or norm_path.startswith("/test/"):
            errors.append(f"Forbidden eval route leaked into OpenAPI spec: {path}")
        if norm_path == "/v1/chat/completions":
            errors.append("Forbidden OpenAI compatibility route /v1/chat/completions")

        if norm_path.startswith("/api/v1/rgpd/subjects/"):
            if "{" in path or "}" in path:
                errors.append(f"RGPD subject route must not contain path parameters: {path}")
            item_params = path_item.get("parameters")
            if isinstance(item_params, list):
                for param in item_params:
                    if isinstance(param, dict) and param.get("in") == "path":
                        errors.append(f"RGPD subject route declares path parameter: {path}")

        for method, op in path_item.items():
            if method not in HTTP_METHODS or not isinstance(op, dict):
                continue

            if norm_path.startswith("/api/v1/rgpd/subjects/"):
                op_params = op.get("parameters")
                if isinstance(op_params, list):
                    for param in op_params:
                        if isinstance(param, dict) and param.get("in") == "path":
                            errors.append(
                                f"RGPD subject {method.upper()} {path} declares path parameter"
                            )

            if (
                norm_path.startswith("/api/v1/")
                and (method, norm_path) not in UNAUTHENTICATED_API_V1_ALLOWLIST
            ):
                op_sec = op.get("security")
                if not (
                    isinstance(op_sec, list)
                    and len(op_sec) > 0
                    and all(isinstance(r, dict) and "bearer_paseto" in r for r in op_sec)
                ):
                    errors.append(
                        f"{method.upper()} {path} must require bearer_paseto security"
                    )

            has_phase = "x-nuka-phase" in op
            has_status = "x-nuka-status" in op
            if require_phase_annotations and not (has_phase and has_status):
                errors.append(
                    f"{method.upper()} {path} missing x-nuka-phase or x-nuka-status"
                )
            elif has_phase != has_status:
                errors.append(
                    f"{method.upper()} {path} must declare both x-nuka-phase and x-nuka-status"
                )
            if has_phase:
                phase = op.get("x-nuka-phase")
                if not isinstance(phase, str) or phase not in VALID_NUKA_PHASES:
                    errors.append(f"{method.upper()} {path} has invalid x-nuka-phase: {phase!r}")
            if has_status:
                status = op.get("x-nuka-status")
                if not isinstance(status, str) or status not in VALID_NUKA_STATUSES:
                    errors.append(f"{method.upper()} {path} has invalid x-nuka-status: {status!r}")

    for schema_name in SIGNED_SCHEMAS:
        target = schemas.get(schema_name)
        if not isinstance(target, dict):
            errors.append(f"Missing required signed schema in components.schemas: {schema_name}")
            continue
        hits: list[str] = []
        _collect_float_hits(schemas, target, schema_name, {schema_name}, hits)
        for hit in hits:
            errors.append(f"RFC 8785 JCS violation (float/number in signed schema): {hit}")

    return errors


def _types_compatible(
    base_types: set[str],
    cand_types: set[str],
    *,
    is_request: bool,
) -> bool:
    if not base_types:
        return not cand_types
    if not cand_types:
        return False
    base_non_null = base_types - {"null"}
    cand_non_null = cand_types - {"null"}
    if base_non_null != cand_non_null:
        return False
    base_nullable = "null" in base_types
    cand_nullable = "null" in cand_types
    if is_request and base_nullable and not cand_nullable:
        return False
    return is_request or base_nullable or not cand_nullable


def _compare_schema(
    base_spec: dict[str, Any],
    cand_spec: dict[str, Any],
    base_schema: dict[str, Any],
    cand_schema: dict[str, Any],
    location: str,
    *,
    is_request: bool,
    errors: list[str],
    depth: int = 0,
) -> None:
    if depth > 16:
        errors.append(f"Schema comparison depth limit (>16) exceeded at {location}")
        return

    b = _resolve_ref(base_spec, base_schema)
    c = _resolve_ref(cand_spec, cand_schema)

    base_types = _normalize_types(b)
    cand_types = _normalize_types(c)
    if not _types_compatible(base_types, cand_types, is_request=is_request):
        errors.append(
            f"Breaking type change at {location}: {sorted(base_types)} -> {sorted(cand_types)}"
        )
        return

    # Enum diff.
    b_has_enum = "enum" in b
    c_has_enum = "enum" in c
    if b_has_enum and not c_has_enum:
        if not is_request:
            errors.append(f"Breaking removed enum constraint on response at {location}")
    elif not b_has_enum and c_has_enum:
        if is_request:
            errors.append(f"Breaking added enum constraint on request at {location}")
    elif b_has_enum and c_has_enum:
        b_enum_raw = b.get("enum")
        c_enum_raw = c.get("enum")
        if isinstance(b_enum_raw, list) and isinstance(c_enum_raw, list):
            b_enum = {_canonical_value(v) for v in b_enum_raw}
            c_enum = {_canonical_value(v) for v in c_enum_raw}
            if is_request and (b_enum - c_enum):
                errors.append(f"Breaking removed request enum value(s) at {location}")
            if not is_request and (c_enum - b_enum):
                errors.append(f"Breaking added response enum value(s) at {location}")
        elif b_enum_raw != c_enum_raw:
            errors.append(f"Breaking enum change at {location}")

    # Combinator diffs (oneOf / anyOf / allOf).
    for comb in ("oneOf", "anyOf", "allOf"):
        b_comb = b.get(comb)
        c_comb = c.get(comb)
        if b_comb is None and c_comb is None:
            continue
        if (
            b_comb is None
            or c_comb is None
            or not isinstance(b_comb, list)
            or not isinstance(c_comb, list)
        ):
            errors.append(f"Breaking {comb} structural change at {location}")
            continue
        b_canon = {_canonical_value(item) for item in b_comb}
        c_canon = {_canonical_value(item) for item in c_comb}
        if b_canon == c_canon:
            continue
        if len(b_comb) != len(c_comb):
            if comb == "allOf":
                errors.append(f"Breaking {comb} change at {location}")
            elif b_canon - c_canon:
                errors.append(f"Breaking removed {comb} branch at {location}")
            elif not is_request and (c_canon - b_canon):
                errors.append(f"Breaking added response {comb} branch at {location}")
            else:
                errors.append(f"Breaking {comb} change at {location}")
        else:
            for idx, (bi, ci) in enumerate(zip(b_comb, c_comb)):
                if isinstance(bi, dict) and isinstance(ci, dict):
                    _compare_schema(
                        base_spec,
                        cand_spec,
                        bi,
                        ci,
                        f"{location}.{comb}[{idx}]",
                        is_request=is_request,
                        errors=errors,
                        depth=depth + 1,
                    )
                elif bi != ci:
                    errors.append(f"Breaking {comb} change at {location}.{comb}[{idx}]")

    base_props = b.get("properties")
    cand_props = c.get("properties")
    base_props_dict = base_props if isinstance(base_props, dict) else {}
    cand_props_dict = cand_props if isinstance(cand_props, dict) else {}

    base_req_raw = b.get("required")
    cand_req_raw = c.get("required")
    base_req = {k for k in base_req_raw if isinstance(k, str)} if isinstance(base_req_raw, list) else set()
    cand_req = {k for k in cand_req_raw if isinstance(k, str)} if isinstance(cand_req_raw, list) else set()

    if is_request:
        added_req = sorted(cand_req - base_req)
        for field in added_req:
            errors.append(f"Breaking new required request field at {location}.{field}")
    else:
        removed_props = sorted(set(base_props_dict.keys()) - set(cand_props_dict.keys()))
        for field in removed_props:
            errors.append(f"Breaking removed response field at {location}.{field}")
        removed_req = sorted(base_req - cand_req)
        for field in removed_req:
            if field in cand_props_dict:
                errors.append(
                    f"Breaking response field made optional at {location}.{field}"
                )

    for field, base_prop in base_props_dict.items():
        if field not in cand_props_dict:
            if is_request:
                errors.append(f"Breaking removed request field at {location}.{field}")
            continue
        cand_prop = cand_props_dict[field]
        if isinstance(base_prop, dict) and isinstance(cand_prop, dict):
            _compare_schema(
                base_spec,
                cand_spec,
                base_prop,
                cand_prop,
                f"{location}.{field}",
                is_request=is_request,
                errors=errors,
                depth=depth + 1,
            )

    base_items = b.get("items")
    cand_items = c.get("items")
    if isinstance(base_items, dict) and isinstance(cand_items, dict):
        _compare_schema(
            base_spec,
            cand_spec,
            base_items,
            cand_items,
            f"{location}[]",
            is_request=is_request,
            errors=errors,
            depth=depth + 1,
        )


def _security_requirements(
    op: dict[str, Any],
    spec: dict[str, Any],
) -> tuple[set[str], bool]:
    sec = op.get("security") if "security" in op else spec.get("security")
    if not isinstance(sec, list):
        return (set(), False)
    schemes: set[str] = set()
    has_empty = False
    for entry in sec:
        if isinstance(entry, dict):
            if not entry:
                has_empty = True
            for key in entry.keys():
                if isinstance(key, str):
                    schemes.add(key)
    return (schemes, has_empty)


def _collect_parameters(
    path_item: dict[str, Any],
    op: dict[str, Any],
) -> dict[tuple[str, str], dict[str, Any]]:
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for source in (path_item.get("parameters"), op.get("parameters")):
        if not isinstance(source, list):
            continue
        for param in source:
            if not isinstance(param, dict):
                continue
            name = param.get("name")
            loc = param.get("in")
            if isinstance(name, str) and isinstance(loc, str):
                merged[(name, loc)] = param
    return merged


def _extract_media_schemas(container: dict[str, Any]) -> dict[str, dict[str, Any] | None]:
    content = container.get("content")
    if not isinstance(content, dict):
        return {}
    out: dict[str, dict[str, Any] | None] = {}
    for media_type, media_obj in content.items():
        if not isinstance(media_type, str) or not isinstance(media_obj, dict):
            continue
        schema = media_obj.get("schema")
        out[media_type] = schema if isinstance(schema, dict) else None
    return out


def check_breaking_changes(
    base_spec: dict[str, Any],
    cand_spec: dict[str, Any],
    *,
    strict: bool = False,
) -> list[str]:
    errors: list[str] = []

    if strict and _canonical_json(base_spec) != _canonical_json(cand_spec):
        errors.append("Strict zero-drift violation: candidate differs from frozen base spec")

    if base_spec.get("openapi") != cand_spec.get("openapi"):
        errors.append(
            f"Breaking openapi version change: {base_spec.get('openapi')!r} -> "
            f"{cand_spec.get('openapi')!r}"
        )

    base_paths = base_spec.get("paths")
    cand_paths = cand_spec.get("paths")
    if not isinstance(base_paths, dict) or not isinstance(cand_paths, dict):
        errors.append("Both base and candidate must contain a paths object")
        return errors

    for path, base_item in base_paths.items():
        if path not in cand_paths:
            errors.append(f"Breaking removed path: {path}")
            continue
        cand_item = cand_paths[path]
        if not isinstance(base_item, dict) or not isinstance(cand_item, dict):
            continue

        for method, base_op in base_item.items():
            if method not in HTTP_METHODS or not isinstance(base_op, dict):
                continue
            if method not in cand_item or not isinstance(cand_item[method], dict):
                errors.append(f"Breaking removed HTTP method: {method.upper()} {path}")
                continue
            cand_op = cand_item[method]

            # Security diff.
            base_sec, base_empty = _security_requirements(base_op, base_spec)
            cand_sec, cand_empty = _security_requirements(cand_op, cand_spec)
            removed_sec = sorted(base_sec - cand_sec)
            for scheme in removed_sec:
                errors.append(
                    f"Breaking removed security scheme {scheme!r} on {method.upper()} {path}"
                )
            added_sec = sorted(cand_sec - base_sec)
            for scheme in added_sec:
                errors.append(
                    f"Breaking added security scheme {scheme!r} on {method.upper()} {path}"
                )
            if cand_empty and not base_empty:
                errors.append(
                    f"Breaking weakened security (empty requirement) on {method.upper()} {path}"
                )

            # Parameters diff.
            base_params = _collect_parameters(base_item, base_op)
            cand_params = _collect_parameters(cand_item, cand_op)
            for key, base_param in base_params.items():
                name, loc = key
                if key not in cand_params:
                    errors.append(
                        f"Breaking removed {loc} parameter {name!r} on {method.upper()} {path}"
                    )
                    continue
                cand_param = cand_params[key]
                base_req = bool(base_param.get("required", False))
                cand_req = bool(cand_param.get("required", False))
                if cand_req and not base_req:
                    errors.append(
                        f"Breaking {loc} parameter {name!r} made required on {method.upper()} {path}"
                    )
                base_ps = base_param.get("schema")
                cand_ps = cand_param.get("schema")
                if isinstance(base_ps, dict) and isinstance(cand_ps, dict):
                    _compare_schema(
                        base_spec,
                        cand_spec,
                        base_ps,
                        cand_ps,
                        f"{method.upper()} {path} param[{loc}:{name}]",
                        is_request=True,
                        errors=errors,
                    )
            for key, cand_param in cand_params.items():
                if key not in base_params and bool(cand_param.get("required", False)):
                    name, loc = key
                    errors.append(
                        f"Breaking new required {loc} parameter {name!r} on {method.upper()} {path}"
                    )

            # Request body diff (including media types).
            base_req_body = base_op.get("requestBody")
            cand_req_body = cand_op.get("requestBody")
            if isinstance(base_req_body, dict) and not isinstance(cand_req_body, dict):
                errors.append(f"Breaking removed requestBody on {method.upper()} {path}")
            elif not isinstance(base_req_body, dict) and isinstance(cand_req_body, dict):
                if bool(cand_req_body.get("required", False)):
                    errors.append(
                        f"Breaking new required requestBody on {method.upper()} {path}"
                    )
            elif isinstance(base_req_body, dict) and isinstance(cand_req_body, dict):
                if bool(cand_req_body.get("required", False)) and not bool(
                    base_req_body.get("required", False)
                ):
                    errors.append(
                        f"Breaking requestBody made required on {method.upper()} {path}"
                    )
                base_media = _extract_media_schemas(base_req_body)
                cand_media = _extract_media_schemas(cand_req_body)
                for media_type, base_schema in base_media.items():
                    if media_type not in cand_media:
                        errors.append(
                            f"Breaking removed request media type {media_type!r} on "
                            f"{method.upper()} {path}"
                        )
                        continue
                    cand_schema = cand_media[media_type]
                    if base_schema is not None and cand_schema is not None:
                        _compare_schema(
                            base_spec,
                            cand_spec,
                            base_schema,
                            cand_schema,
                            f"{method.upper()} {path} request[{media_type}]",
                            is_request=True,
                            errors=errors,
                        )

            # Responses diff (including media types).
            base_resps = base_op.get("responses")
            cand_resps = cand_op.get("responses")
            if isinstance(base_resps, dict) and isinstance(cand_resps, dict):
                for status_code, base_resp in base_resps.items():
                    if status_code not in cand_resps:
                        errors.append(
                            f"Breaking removed response status {status_code} on "
                            f"{method.upper()} {path}"
                        )
                        continue
                    cand_resp = cand_resps[status_code]
                    if isinstance(base_resp, dict) and isinstance(cand_resp, dict):
                        base_media = _extract_media_schemas(base_resp)
                        cand_media = _extract_media_schemas(cand_resp)
                        for media_type, base_schema in base_media.items():
                            if media_type not in cand_media:
                                errors.append(
                                    f"Breaking removed response media type {media_type!r} "
                                    f"for status {status_code} on {method.upper()} {path}"
                                )
                                continue
                            cand_schema = cand_media[media_type]
                            if base_schema is not None and cand_schema is not None:
                                _compare_schema(
                                    base_spec,
                                    cand_spec,
                                    base_schema,
                                    cand_schema,
                                    f"{method.upper()} {path} response[{status_code}][{media_type}]",
                                    is_request=False,
                                    errors=errors,
                                )

    return errors


def _run_oasdiff(base_path: Path, cand_path: Path) -> list[str]:
    oasdiff_bin = shutil.which("oasdiff")
    if oasdiff_bin is None:
        print("skip: oasdiff not installed in PATH; ran stdlib breaking-change checks", file=sys.stderr)
        return []
    proc = subprocess.run(
        [oasdiff_bin, "breaking", str(base_path), str(cand_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        return [f"oasdiff breaking failed (exit {proc.returncode}): {detail}"]
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate Nuka OpenAPI 3.1.0 invariants and breaking-change compatibility."
    )
    parser.add_argument("--candidate", required=True, type=Path, help="Candidate OpenAPI JSON path")
    parser.add_argument("--base", type=Path, help="Frozen base OpenAPI JSON path for diff checks")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Require exact canonical JSON equality between --base and --candidate",
    )
    parser.add_argument(
        "--oasdiff",
        action="store_true",
        help="Also invoke oasdiff breaking if oasdiff is installed in PATH",
    )
    parser.add_argument(
        "--require-phase-annotations",
        action="store_true",
        help="Require x-nuka-phase and x-nuka-status on every HTTP operation",
    )
    args = parser.parse_args(argv)

    if args.strict and args.base is None:
        print("error: --strict requires --base", file=sys.stderr)
        return 2

    try:
        cand_spec = _load_json(args.candidate)
        base_spec = _load_json(args.base) if args.base is not None else None
    except (OSError, ValueError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    errors = validate_invariants(
        cand_spec,
        require_phase_annotations=args.require_phase_annotations,
    )
    if base_spec is not None:
        errors.extend(check_breaking_changes(base_spec, cand_spec, strict=args.strict))
        if args.oasdiff and args.base is not None:
            errors.extend(_run_oasdiff(args.base, args.candidate))

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    mode = "strict zero-drift" if args.strict else ("breaking-diff" if args.base else "invariants")
    print(f"OK: OpenAPI 3.1.0 {mode} check passed for {args.candidate}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
