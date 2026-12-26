"""Mirrored Pydantic v2 DTOs matching frozen `contracts/openapi.v1.json` (Nuka v5.4.0).

All models are immutable (`frozen=True`) and reject unknown fields (`extra="forbid"`).
Zero floating-point fields across signed schemas (RFC 8785 JCS invariant).
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ProblemDetails(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    type: str
    title: str
    status: int = Field(ge=100, le=599)
    detail: str
    trace_id: str


class HealthzResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    v: Literal[1]
    status: str
    version: str
    sku: str


class ReadyzResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    v: Literal[1]
    status: str
    vault_ready: bool
    ephemeral_ready: bool
    audit_epoch_id: int = Field(ge=1)


class AuditSealDto(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    tenant_id: str
    epoch_id: int = Field(ge=1)
    seal_reason: str
    prev_seal_hash: str
    last_purged_audit_id: int = Field(ge=0)
    last_purged_entry_mac: str
    audit_key_epoch: int = Field(ge=0, le=4294967295)
    sealed_at: str
    server_sig_ed25519: str


class AuditCheckpointDto(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    max_id: int = Field(ge=0)
    epoch_id: int = Field(ge=1)
    audit_key_epoch: int = Field(ge=0, le=4294967295)
    entry_mac: str
    server_sig_ed25519: str


class AuditEpochsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    v: Literal[1]
    seals: list[AuditSealDto]
    next_cursor: int | None = None
    audit_checkpoint: AuditCheckpointDto


class DrChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    client_prev_known_epoch: int = Field(ge=0)


class DrChallengeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    v: Literal[1]
    tenant_id: str
    restored_epoch_id: int = Field(ge=1)
    client_prev_known_epoch: int = Field(ge=0)
    new_epoch_id: int = Field(ge=1)
    dr_challenge_nonce: str
    expires_at: str


class DrAckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    v: Literal[1]
    tenant_id: str
    restored_epoch_id: int = Field(ge=1)
    client_prev_known_epoch: int = Field(ge=0)
    new_epoch_id: int = Field(ge=1)
    dr_challenge_nonce: str
    client_timestamp: int
    client_signature_es256: str


class DrAckResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    v: Literal[1]
    seal: AuditSealDto
    audit_checkpoint: AuditCheckpointDto


__all__ = [
    "AuditCheckpointDto",
    "AuditEpochsResponse",
    "AuditSealDto",
    "DrAckRequest",
    "DrAckResponse",
    "DrChallengeRequest",
    "DrChallengeResponse",
    "HealthzResponse",
    "ProblemDetails",
    "ReadyzResponse",
]
