"""Gate 1 (TDD Red) Pydantic v2 contract parity tests against contracts/openapi.v1.json."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from contracts.pydantic_models import (  # noqa: E402
    AuditCheckpointDto,
    AuditEpochsResponse,
    AuditSealDto,
    DrAckRequest,
    DrAckResponse,
    DrChallengeRequest,
    DrChallengeResponse,
    HealthzResponse,
    ProblemDetails,
    ReadyzResponse,
)

OPENAPI_PATH = REPO_ROOT / "contracts" / "openapi.v1.json"

MODEL_REGISTRY: dict[str, type[BaseModel]] = {
    "ProblemDetails": ProblemDetails,
    "HealthzResponse": HealthzResponse,
    "ReadyzResponse": ReadyzResponse,
    "AuditSealDto": AuditSealDto,
    "AuditCheckpointDto": AuditCheckpointDto,
    "AuditEpochsResponse": AuditEpochsResponse,
    "DrChallengeRequest": DrChallengeRequest,
    "DrChallengeResponse": DrChallengeResponse,
    "DrAckRequest": DrAckRequest,
    "DrAckResponse": DrAckResponse,
}


def _load_spec() -> dict[str, Any]:
    return json.loads(OPENAPI_PATH.read_text(encoding="utf-8"))


def _sample_seal() -> dict[str, Any]:
    return {
        "tenant_id": "tnt_parity",
        "epoch_id": 1,
        "seal_reason": "GENESIS",
        "prev_seal_hash": "0" * 64,
        "last_purged_audit_id": 0,
        "last_purged_entry_mac": "0" * 64,
        "audit_key_epoch": 1,
        "sealed_at": "2026-12-26T00:00:00Z",
        "server_sig_ed25519": "AAAA",
    }


def _sample_checkpoint() -> dict[str, Any]:
    return {
        "max_id": 1,
        "epoch_id": 1,
        "audit_key_epoch": 1,
        "entry_mac": "a" * 64,
        "server_sig_ed25519": "BBBB",
    }


def test_openapi_snapshot_is_3_1_0() -> None:
    spec = _load_spec()
    assert spec["openapi"] == "3.1.0"
    assert spec["info"]["version"] == "5.4.0"


@pytest.mark.parametrize("schema_name,model_cls", MODEL_REGISTRY.items())
def test_field_and_required_parity_and_extra_forbid(
    schema_name: str,
    model_cls: type[BaseModel],
) -> None:
    spec = _load_spec()
    schemas = spec["components"]["schemas"]
    assert schema_name in schemas, f"Missing schema {schema_name} in openapi.v1.json"
    schema = schemas[schema_name]

    expected_props = set(schema.get("properties", {}).keys())
    expected_required = set(schema.get("required", []))

    actual_fields = set(model_cls.model_fields.keys())
    actual_required = {
        name for name, field in model_cls.model_fields.items() if field.is_required()
    }

    assert actual_fields == expected_props, (
        f"{schema_name} field mismatch: {actual_fields} != {expected_props}"
    )
    assert actual_required == expected_required, (
        f"{schema_name} required mismatch: {actual_required} != {expected_required}"
    )
    assert model_cls.model_config.get("extra") == "forbid"


@pytest.mark.parametrize(
    "model_cls,payload",
    [
        (
            ProblemDetails,
            {
                "type": "https://nuka.local/problems/unauthorized",
                "title": "Unauthorized",
                "status": 401,
                "detail": "missing bearer token",
                "trace_id": "tr_0000000000000001",
            },
        ),
        (
            HealthzResponse,
            {"v": 1, "status": "ok", "version": "5.4.0", "sku": "sku-personal"},
        ),
        (
            ReadyzResponse,
            {
                "v": 1,
                "status": "ready",
                "vault_ready": True,
                "ephemeral_ready": True,
                "audit_epoch_id": 1,
            },
        ),
        (AuditSealDto, _sample_seal()),
        (AuditCheckpointDto, _sample_checkpoint()),
        (
            AuditEpochsResponse,
            {
                "v": 1,
                "seals": [_sample_seal()],
                "next_cursor": None,
                "audit_checkpoint": _sample_checkpoint(),
            },
        ),
        (DrChallengeRequest, {"client_prev_known_epoch": 1}),
        (
            DrChallengeResponse,
            {
                "v": 1,
                "tenant_id": "tnt_parity",
                "restored_epoch_id": 1,
                "client_prev_known_epoch": 1,
                "new_epoch_id": 2,
                "dr_challenge_nonce": "f" * 64,
                "expires_at": "2026-12-26T00:05:00Z",
            },
        ),
        (
            DrAckRequest,
            {
                "v": 1,
                "tenant_id": "tnt_parity",
                "restored_epoch_id": 1,
                "client_prev_known_epoch": 1,
                "new_epoch_id": 2,
                "dr_challenge_nonce": "f" * 64,
                "client_timestamp": 1798200000,
                "client_signature_es256": "MEQCIA==",
            },
        ),
        (
            DrAckResponse,
            {
                "v": 1,
                "seal": _sample_seal(),
                "audit_checkpoint": _sample_checkpoint(),
            },
        ),
    ],
)
def test_round_trip_and_rejects_unknown_fields(
    model_cls: type[BaseModel],
    payload: dict[str, Any],
) -> None:
    instance = model_cls.model_validate(payload)
    rehydrated = model_cls.model_validate_json(instance.model_dump_json())
    assert rehydrated == instance

    if "v" in payload:
        assert instance.model_dump()["v"] == 1
        bad_v = dict(payload, v=2)
        with pytest.raises(ValidationError):
            model_cls.model_validate(bad_v)

    with_extra = dict(payload, unexpected_field="nope")
    with pytest.raises(ValidationError):
        model_cls.model_validate(with_extra)


def test_strict_type_and_numeric_bounds_enforced() -> None:
    assert ProblemDetails.model_config.get("strict") is True

    # Reject string for int status and out-of-range HTTP status codes.
    base_problem = {
        "type": "https://nuka.local/problems/unauthorized",
        "title": "Unauthorized",
        "status": 401,
        "detail": "missing bearer token",
        "trace_id": "tr_0000000000000001",
    }
    for bad_status in ("401", 401.0, True, 99, 600):
        with pytest.raises(ValidationError):
            ProblemDetails.model_validate(dict(base_problem, status=bad_status))

    # Reject float, bool, and negative values for epoch fields.
    for bad_epoch in (1.0, True, -1):
        with pytest.raises(ValidationError):
            DrChallengeRequest.model_validate({"client_prev_known_epoch": bad_epoch})

    with pytest.raises(ValidationError):
        ReadyzResponse.model_validate(
            {
                "v": 1,
                "status": "ready",
                "vault_ready": True,
                "ephemeral_ready": True,
                "audit_epoch_id": 0,
            }
        )

    bad_seal_cases = [
        {"epoch_id": 0},
        {"epoch_id": -1},
        {"last_purged_audit_id": -1},
        {"audit_key_epoch": -1},
        {"audit_key_epoch": 4294967296},
        {"audit_key_epoch": True},
        {"epoch_id": 1.0},
    ]
    for override in bad_seal_cases:
        with pytest.raises(ValidationError):
            AuditSealDto.model_validate(dict(_sample_seal(), **override))

    bad_checkpoint_cases = [
        {"max_id": -1},
        {"epoch_id": 0},
        {"audit_key_epoch": -1},
        {"audit_key_epoch": 4294967296},
        {"max_id": 1.0},
        {"epoch_id": True},
    ]
    for override in bad_checkpoint_cases:
        with pytest.raises(ValidationError):
            AuditCheckpointDto.model_validate(dict(_sample_checkpoint(), **override))

    base_dr_chal = {
        "v": 1,
        "tenant_id": "tnt_parity",
        "restored_epoch_id": 1,
        "client_prev_known_epoch": 1,
        "new_epoch_id": 2,
        "dr_challenge_nonce": "f" * 64,
        "expires_at": "2026-12-26T00:05:00Z",
    }
    for override in (
        {"restored_epoch_id": 0},
        {"client_prev_known_epoch": -1},
        {"new_epoch_id": 0},
    ):
        with pytest.raises(ValidationError):
            DrChallengeResponse.model_validate(dict(base_dr_chal, **override))

    base_dr_ack = {
        "v": 1,
        "tenant_id": "tnt_parity",
        "restored_epoch_id": 1,
        "client_prev_known_epoch": 1,
        "new_epoch_id": 2,
        "dr_challenge_nonce": "f" * 64,
        "client_timestamp": 1798200000,
        "client_signature_es256": "MEQCIA==",
    }
    for override in (
        {"restored_epoch_id": 0},
        {"client_prev_known_epoch": -1},
        {"new_epoch_id": 0},
        {"client_timestamp": 1798200000.0},
        {"client_timestamp": False},
    ):
        with pytest.raises(ValidationError):
            DrAckRequest.model_validate(dict(base_dr_ack, **override))
