"""Cross-channel trail scorer and takeover-stage assessor for Trail."""

from __future__ import annotations

from datetime import UTC, datetime

from memory import CorrelatorAssessment, RawSignal, SharedMemoryStore, TakeoverStage


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _classify_stage(score: float) -> TakeoverStage:
    if score >= 0.80:
        return "draining_imminent"
    if score >= 0.55:
        return "takeover_in_progress"
    if score >= 0.30:
        return "recon"
    return "benign"


class TrailCorrelator:
    """Scores an account's cross-channel trail from SharedMemoryStore."""

    def __init__(self, store: SharedMemoryStore) -> None:
        self._store = store
        self._assessments: dict[str, CorrelatorAssessment] = {}

    def score_account(
        self,
        account_id: str,
        *,
        ring_id: str | None = None,
        ring_propagated: bool = False,
        now: datetime | None = None,
    ) -> CorrelatorAssessment:
        """Compute and store the latest CorrelatorAssessment for an account."""
        current = _ensure_utc(now or datetime.now(UTC))
        signals = self._store.query_raw_signals(account_id=account_id, now=current)

        if not signals:
            base_score = 0.35 if ring_propagated else 0.0
            assessment = CorrelatorAssessment(
                account_id=account_id,
                trail_score=base_score,
                stage=_classify_stage(base_score),
                ring_id=ring_id,
                timestamp=current,
            )
            self._assessments[account_id] = assessment
            return assessment

        score, matched_ids = self._compute_score(signals, ring_propagated=ring_propagated)
        assessment = CorrelatorAssessment(
            account_id=account_id,
            trail_score=score,
            stage=_classify_stage(score),
            contributing_signals=[s.signal_id for s in signals],
            matched_confirmed_patterns=matched_ids,
            ring_id=ring_id,
            timestamp=current,
        )
        self._assessments[account_id] = assessment
        return assessment

    def rescore_accounts(
        self,
        account_ids: list[str],
        *,
        ring_id: str | None = None,
        ring_propagated: bool = True,
        now: datetime | None = None,
    ) -> list[CorrelatorAssessment]:
        """Rescore a batch of accounts (e.g., after fraud-ring label propagation)."""
        return [
            self.score_account(
                acct_id,
                ring_id=ring_id,
                ring_propagated=ring_propagated,
                now=now,
            )
            for acct_id in account_ids
        ]

    def get_assessment(self, account_id: str) -> CorrelatorAssessment | None:
        """Return the most recent assessment for an account, if any."""
        return self._assessments.get(account_id)

    def _compute_score(
        self,
        signals: list[RawSignal],
        *,
        ring_propagated: bool,
    ) -> tuple[float, list[str]]:
        max_sev = max(s.severity for s in signals)
        avg_sev = sum(s.severity for s in signals) / len(signals)
        base = 0.6 * max_sev + 0.4 * avg_sev

        channels = {s.channel for s in signals}
        diversity_bonus = min(0.25, max(0, len(channels) - 1) * 0.085)

        timestamps = [_ensure_utc(s.timestamp) for s in signals]
        span_seconds = (max(timestamps) - min(timestamps)).total_seconds()
        proximity_bonus = 0.08 if len(signals) >= 2 and span_seconds <= 1800 else 0.0

        fps = [s.entities.device_fingerprint for s in signals if s.entities.device_fingerprint]
        ips = [s.entities.ip for s in signals if s.entities.ip]
        payees = [s.entities.payee_id for s in signals if s.entities.payee_id]
        seq = [f"{s.channel}:{s.signal_type}" for s in signals]

        matched = self._store.match_confirmed_patterns(
            device_fingerprints=fps,
            ips=ips,
            payees=payees,
            sequence_signature=seq,
        )
        matched_ids = [p.pattern_id for p in matched]
        pattern_bonus = 0.15 if matched_ids else 0.0
        ring_bonus = 0.15 if ring_propagated else 0.0

        total = min(1.0, round(base + diversity_bonus + proximity_bonus + pattern_bonus + ring_bonus, 4))
        return total, matched_ids
