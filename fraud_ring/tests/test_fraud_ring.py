"""Unit tests for FraudRingEngine."""

from __future__ import annotations

from datetime import UTC, datetime

from correlator import TrailCorrelator
from fraud_ring import FraudRingEngine
from memory import RawSignal, SharedMemoryStore, SignalEntities


def test_detect_communities_and_propagate_labels() -> None:
    store = SharedMemoryStore()
    correlator = TrailCorrelator(store)
    engine = FraudRingEngine(store)
    t0 = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)

    signals = [
        RawSignal(
            signal_id="s1",
            account_id="acct_a",
            channel="device",
            signal_type="new_device_reuse",
            severity=0.60,
            entities=SignalEntities(device_fingerprint="fp_shared"),
            timestamp=t0,
        ),
        RawSignal(
            signal_id="s2",
            account_id="acct_b",
            channel="device",
            signal_type="new_device_reuse",
            severity=0.50,
            entities=SignalEntities(device_fingerprint="fp_shared", payee_id="payee_mule"),
            timestamp=t0,
        ),
        RawSignal(
            signal_id="s3",
            account_id="acct_c",
            channel="transaction",
            signal_type="small_test_payment",
            severity=0.55,
            entities=SignalEntities(payee_id="payee_mule"),
            timestamp=t0,
        ),
        RawSignal(
            signal_id="s4",
            account_id="acct_solo",
            channel="login",
            signal_type="new_asn",
            severity=0.20,
            entities=SignalEntities(ip="10.0.0.1"),
            timestamp=t0,
        ),
    ]
    for sig in signals:
        store.write_raw_signal(sig)

    engine.build_from_memory(now=t0)
    communities = engine.detect_communities(min_size=2)
    assert len(communities) == 1
    assert communities[0].account_ids == ["acct_a", "acct_b", "acct_c"]
    assert "device:fp_shared" in communities[0].shared_entities
    assert "payee:payee_mule" in communities[0].shared_entities

    neighbors = engine.propagate_confirmed_label(
        "acct_a",
        max_hops=2,
        correlator=correlator,
        now=t0,
    )
    assert neighbors == ["acct_b", "acct_c"]

    b_assessment = correlator.get_assessment("acct_b")
    assert b_assessment is not None
    assert b_assessment.ring_id == "ring_01"
    assert b_assessment.trail_score >= 0.65
