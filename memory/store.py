"""Dual-datapack shared memory store for Trail."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from .schemas import ChannelType, ConfirmedPattern, RawSignal


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class SharedMemoryStore:
    """In-memory dual-datapack store separating TTL raw signals from confirmed patterns."""

    def __init__(self) -> None:
        self._raw_signals: dict[str, tuple[RawSignal, datetime]] = {}
        self._confirmed_patterns: dict[str, ConfirmedPattern] = {}

    def write_raw_signal(self, signal: RawSignal) -> RawSignal:
        """Store a risk signal in the short-retention raw_signals datapack."""
        ts = _ensure_utc(signal.timestamp)
        expires_at = ts + timedelta(seconds=signal.ttl_seconds)
        self._raw_signals[signal.signal_id] = (signal, expires_at)
        return signal

    def query_raw_signals(
        self,
        account_id: str | None = None,
        channel: ChannelType | None = None,
        now: datetime | None = None,
    ) -> list[RawSignal]:
        """Return active (non-expired) raw signals, optionally filtered by account or channel."""
        current = _ensure_utc(now or datetime.now(UTC))
        results: list[RawSignal] = []
        for signal, expires_at in self._raw_signals.values():
            if expires_at <= current:
                continue
            if account_id is not None and signal.account_id != account_id:
                continue
            if channel is not None and signal.channel != channel:
                continue
            results.append(signal)
        results.sort(key=lambda s: _ensure_utc(s.timestamp))
        return results

    def purge_expired(self, now: datetime | None = None) -> int:
        """Remove expired records from raw_signals and return the number purged."""
        current = _ensure_utc(now or datetime.now(UTC))
        expired_ids = [
            sig_id
            for sig_id, (_, expires_at) in self._raw_signals.items()
            if expires_at <= current
        ]
        for sig_id in expired_ids:
            del self._raw_signals[sig_id]
        return len(expired_ids)

    def write_confirmed_pattern(self, pattern: ConfirmedPattern) -> ConfirmedPattern:
        """Persist a human-confirmed takeover or fraud-ring pattern."""
        if not pattern.confirmed_by.strip():
            raise ValueError("confirmed_by must be a non-empty analyst identifier")
        self._confirmed_patterns[pattern.pattern_id] = pattern
        return pattern

    def list_confirmed_patterns(self) -> list[ConfirmedPattern]:
        """Return all persistent confirmed patterns."""
        return sorted(
            self._confirmed_patterns.values(),
            key=lambda p: _ensure_utc(p.confirmed_at),
        )

    def match_confirmed_patterns(
        self,
        device_fingerprints: list[str] | None = None,
        ips: list[str] | None = None,
        payees: list[str] | None = None,
        sequence_signature: list[str] | None = None,
    ) -> list[ConfirmedPattern]:
        """Find confirmed patterns matching any provided indicator or sequence."""
        fp_set = set(device_fingerprints or [])
        ip_set = set(ips or [])
        payee_set = set(payees or [])
        seq_list = sequence_signature or []

        matches: list[ConfirmedPattern] = []
        for pattern in self._confirmed_patterns.values():
            ind = pattern.indicators
            if (
                (fp_set and fp_set.intersection(ind.device_fingerprints))
                or (ip_set and ip_set.intersection(ind.ips))
                or (payee_set and payee_set.intersection(ind.payees))
                or (seq_list and ind.sequence_signature and seq_list == ind.sequence_signature)
            ):
                matches.append(pattern)
        return matches
