"""Shared Pydantic v2 schemas for Trail's dual-datapack memory and assessments."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field

ChannelType = Literal["login", "device", "support_reset", "transaction"]
PatternType = Literal["confirmed_takeover", "fraud_ring"]
TakeoverStage = Literal["benign", "recon", "takeover_in_progress", "draining_imminent"]
StepUpDecision = Literal["allow", "challenge", "block"]


def _utc_now() -> datetime:
    return datetime.now(UTC)


class SignalEntities(BaseModel):
    """Normalized entity identifiers extracted from a channel event."""

    ip: str | None = None
    asn: str | None = None
    device_fingerprint: str | None = None
    payee_id: str | None = None
    contact_hash: str | None = None


class RawSignal(BaseModel):
    """Short-retention risk signal emitted by a channel detection agent."""

    signal_id: str = Field(default_factory=lambda: f"sig_{uuid4().hex[:12]}")
    account_id: str = Field(min_length=1)
    channel: ChannelType
    signal_type: str = Field(min_length=1)
    severity: float = Field(ge=0.0, le=1.0)
    entities: SignalEntities = Field(default_factory=SignalEntities)
    evidence: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=_utc_now)
    ttl_seconds: int = Field(default=86400, gt=0)


class PatternIndicators(BaseModel):
    """Reusable attacker indicators stored in confirmed_patterns."""

    device_fingerprints: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    payees: list[str] = Field(default_factory=list)
    sequence_signature: list[str] = Field(default_factory=list)


class ConfirmedPattern(BaseModel):
    """Persistent fraud signature written only upon explicit analyst confirmation."""

    pattern_id: str = Field(default_factory=lambda: f"pat_{uuid4().hex[:12]}")
    pattern_type: PatternType
    account_ids: list[str] = Field(min_length=1)
    indicators: PatternIndicators = Field(default_factory=PatternIndicators)
    confirmed_by: str = Field(min_length=1)
    analyst_notes: str = ""
    confirmed_at: datetime = Field(default_factory=_utc_now)


class CorrelatorAssessment(BaseModel):
    """Cross-channel trail score, stage, and optional Step-Up decision."""

    assessment_id: str = Field(default_factory=lambda: f"asmt_{uuid4().hex[:12]}")
    account_id: str = Field(min_length=1)
    trail_score: float = Field(ge=0.0, le=1.0)
    stage: TakeoverStage
    contributing_signals: list[str] = Field(default_factory=list)
    matched_confirmed_patterns: list[str] = Field(default_factory=list)
    ring_id: str | None = None
    decision: StepUpDecision | None = None
    playbook_rule_id: str | None = None
    reason: str | None = None
    timestamp: datetime = Field(default_factory=_utc_now)
