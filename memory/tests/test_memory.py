"""Unit tests for Trail dual-datapack SharedMemoryStore."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from memory import (
    ConfirmedPattern,
    PatternIndicators,
    RawSignal,
    SharedMemoryStore,
    SignalEntities,
)


def test_raw_signal_write_query_and_ttl_purge() -> None:
    store = SharedMemoryStore()
    t0 = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)

    sig_login = RawSignal(
        signal_id="sig_1",
        account_id="acct_1042",
        channel="login",
        signal_type="credential_burst",
        severity=0.65,
        entities=SignalEntities(ip="185.220.101.4", asn="AS205100"),
        timestamp=t0,
        ttl_seconds=60,
    )
    sig_device = RawSignal(
        signal_id="sig_2",
        account_id="acct_1042",
        channel="device",
        signal_type="new_device_reuse",
        severity=0.70,
        entities=SignalEntities(device_fingerprint="fp_9a8b7c"),
        timestamp=t0 + timedelta(seconds=10),
        ttl_seconds=300,
    )

    store.write_raw_signal(sig_login)
    store.write_raw_signal(sig_device)

    all_acct = store.query_raw_signals(account_id="acct_1042", now=t0 + timedelta(seconds=20))
    assert [s.signal_id for s in all_acct] == ["sig_1", "sig_2"]

    only_login = store.query_raw_signals(
        account_id="acct_1042",
        channel="login",
        now=t0 + timedelta(seconds=20),
    )
    assert [s.signal_id for s in only_login] == ["sig_1"]

    # After 65s, sig_1 (ttl=60) is expired and purged; sig_2 (ttl=300) remains
    purged = store.purge_expired(now=t0 + timedelta(seconds=65))
    assert purged == 1
    remaining = store.query_raw_signals(account_id="acct_1042", now=t0 + timedelta(seconds=65))
    assert [s.signal_id for s in remaining] == ["sig_2"]


def test_confirmed_pattern_persistence_and_matching() -> None:
    store = SharedMemoryStore()
    t0 = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)

    pattern = ConfirmedPattern(
        pattern_id="pat_1",
        pattern_type="confirmed_takeover",
        account_ids=["acct_1042"],
        indicators=PatternIndicators(
            device_fingerprints=["fp_9a8b7c"],
            ips=["185.220.101.4"],
            payees=["payee_889"],
            sequence_signature=[
                "login:credential_burst",
                "device:new_device_reuse",
            ],
        ),
        confirmed_by="analyst_gopal",
        analyst_notes="Confirmed ATO",
        confirmed_at=t0,
    )
    store.write_confirmed_pattern(pattern)

    # Purging expired raw signals never deletes confirmed patterns
    store.purge_expired(now=t0 + timedelta(days=30))
    assert len(store.list_confirmed_patterns()) == 1

    assert len(store.match_confirmed_patterns(device_fingerprints=["fp_9a8b7c"])) == 1
    assert len(store.match_confirmed_patterns(ips=["185.220.101.4"])) == 1
    assert len(store.match_confirmed_patterns(payees=["payee_889"])) == 1
    assert (
        len(
            store.match_confirmed_patterns(
                sequence_signature=["login:credential_burst", "device:new_device_reuse"]
            )
        )
        == 1
    )
    assert store.match_confirmed_patterns(ips=["1.2.3.4"]) == []


def test_confirmed_pattern_requires_non_empty_analyst() -> None:
    store = SharedMemoryStore()
    pattern = ConfirmedPattern(
        pattern_type="fraud_ring",
        account_ids=["acct_1"],
        confirmed_by="   ",
    )
    with pytest.raises(ValueError, match="confirmed_by"):
        store.write_confirmed_pattern(pattern)
