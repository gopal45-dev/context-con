"""Unit tests for TrailCorrelator."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from correlator import TrailCorrelator
from memory import (
    ConfirmedPattern,
    PatternIndicators,
    RawSignal,
    SharedMemoryStore,
    SignalEntities,
)


def test_single_low_signal_is_benign_or_recon() -> None:
    store = SharedMemoryStore()
    correlator = TrailCorrelator(store)
    t0 = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)

    store.write_raw_signal(
        RawSignal(
            signal_id="sig_1",
            account_id="acct_clean",
            channel="login",
            signal_type="new_asn",
            severity=0.25,
            timestamp=t0,
        )
    )

    assessment = correlator.score_account("acct_clean", now=t0 + timedelta(seconds=5))
    assert assessment.stage == "benign"
    assert assessment.trail_score < 0.30
    assert assessment.contributing_signals == ["sig_1"]


def test_cross_channel_ato_trail_reaches_draining_imminent() -> None:
    store = SharedMemoryStore()
    correlator = TrailCorrelator(store)
    t0 = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)

    signals = [
        RawSignal(
            signal_id="sig_login",
            account_id="acct_1042",
            channel="login",
            signal_type="credential_burst",
            severity=0.55,
            entities=SignalEntities(ip="185.220.101.4"),
            timestamp=t0,
        ),
        RawSignal(
            signal_id="sig_device",
            account_id="acct_1042",
            channel="device",
            signal_type="new_device_reuse",
            severity=0.60,
            entities=SignalEntities(device_fingerprint="fp_9a8b7c"),
            timestamp=t0 + timedelta(minutes=2),
        ),
        RawSignal(
            signal_id="sig_reset",
            account_id="acct_1042",
            channel="support_reset",
            signal_type="password_reset",
            severity=0.60,
            timestamp=t0 + timedelta(minutes=5),
        ),
        RawSignal(
            signal_id="sig_tx",
            account_id="acct_1042",
            channel="transaction",
            signal_type="small_test_payment",
            severity=0.65,
            entities=SignalEntities(payee_id="payee_889"),
            timestamp=t0 + timedelta(minutes=10),
        ),
    ]
    for sig in signals:
        store.write_raw_signal(sig)

    assessment = correlator.score_account("acct_1042", now=t0 + timedelta(minutes=12))
    assert assessment.stage == "draining_imminent"
    assert assessment.trail_score >= 0.80
    assert len(assessment.contributing_signals) == 4


def test_confirmed_pattern_and_ring_propagation_boost_score() -> None:
    store = SharedMemoryStore()
    correlator = TrailCorrelator(store)
    t0 = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)

    store.write_confirmed_pattern(
        ConfirmedPattern(
            pattern_id="pat_ring_1",
            pattern_type="fraud_ring",
            account_ids=["acct_other"],
            indicators=PatternIndicators(device_fingerprints=["fp_9a8b7c"]),
            confirmed_by="analyst_gopal",
            confirmed_at=t0,
        )
    )
    store.write_raw_signal(
        RawSignal(
            signal_id="sig_dev",
            account_id="acct_neighbor",
            channel="device",
            signal_type="new_device_reuse",
            severity=0.50,
            entities=SignalEntities(device_fingerprint="fp_9a8b7c"),
            timestamp=t0 + timedelta(minutes=1),
        )
    )

    rescored = correlator.rescore_accounts(
        ["acct_neighbor"],
        ring_id="ring_01",
        ring_propagated=True,
        now=t0 + timedelta(minutes=2),
    )
    assert len(rescored) == 1
    assert rescored[0].ring_id == "ring_01"
    assert rescored[0].matched_confirmed_patterns == ["pat_ring_1"]
    assert rescored[0].trail_score >= 0.80
