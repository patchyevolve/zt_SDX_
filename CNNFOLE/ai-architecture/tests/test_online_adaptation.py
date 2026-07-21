"""
Test online adaptation — slow SGD on benign frames during inference.

Measures:
  - Reconstruction error decreases over time on benign traffic
  - Weight drift (weights don't change catastrophically)
  - Detection preserved (attack still flagged after adaptation)
"""
import os
import sys
import time

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cnn.cnn_engine import CNNEngine
from event_bus import EventBus
from training.train_weights import load_csv_data, _project, CNNLayer


def banner(title):
    print(f"\n{'='*70}")
    print(f"  {title}")
    print(f"{'='*70}")


def make_pkt(bytes_in=100, bytes_out=50, port_src=12345, port_dst=80,
             protocol=6, flags=2, entropy=0.3, rate_hz=100):
    return {
        "bytes_in": bytes_in, "bytes_out": bytes_out,
        "port_src": port_src, "port_dst": port_dst,
        "protocol": protocol, "flags": flags,
        "entropy": entropy, "rate_hz": rate_hz,
    }


def test_adaptation_reduces_error():
    """After N benign frames, reconstruction error should decrease."""
    banner("Step 2a: Adaptation reduces reconstruction error on benign traffic")
    bus = EventBus()
    engine = CNNEngine(bus, adapt_lr=1e-4, adapt_threshold=0.5)

    errors_before = []
    errors_after = []
    src = "10.0.0.1"

    for i in range(200):
        pkt = make_pkt(
            bytes_in=100 + i % 50,
            bytes_out=50 + i % 30,
            rate_hz=100 + i * 2,
            entropy=0.2 + (i % 10) * 0.01,
        )
        result = engine.process_event({
            "payload": pkt, "frame_id": i, "source": src,
            "event_type": "NetworkPacket",
        })
        err = result.get("recon_error", 0)
        if i < 20:
            errors_before.append(err)
        if i >= 180:
            errors_after.append(err)

    avg_before = np.mean(errors_before) if errors_before else 0
    avg_after = np.mean(errors_after) if errors_after else 0
    reduction = (avg_before - avg_after) / max(avg_before, 1e-9) * 100

    print(f"  Adaptations performed: {engine._adapt_count}")
    print(f"  Avg recon err (first 20):  {avg_before:.6f}")
    print(f"  Avg recon err (last 20):   {avg_after:.6f}")
    print(f"  Reduction:                 {reduction:.1f}%")
    print(f"  Adaptation count:          {engine._adapt_count}")
    assert avg_after < avg_before, "Reconstruction error should decrease"
    return {
        "err_before": avg_before,
        "err_after": avg_after,
        "reduction_pct": reduction,
        "adapt_count": engine._adapt_count,
    }


def test_weight_stability():
    """After adaptation, weights should have changed only slightly."""
    banner("Step 2b: Weight stability (weights drift slowly)")
    bus = EventBus()
    engine = CNNEngine(bus, adapt_lr=1e-4, adapt_threshold=0.5)

    W_enc_before = engine.autoencoder.enc1.W.copy()
    W_dec_before = engine.autoencoder.dec1.W.copy()

    src = "10.0.0.2"
    for i in range(500):
        pkt = make_pkt(
            bytes_in=200 + i % 100,
            bytes_out=100 + i % 50,
            rate_hz=500 + i,
        )
        engine.process_event({
            "payload": pkt, "frame_id": i, "source": src,
            "event_type": "NetworkPacket",
        })

    W_enc_after = engine.autoencoder.enc1.W
    W_dec_after = engine.autoencoder.dec1.W

    enc_drift = float(np.mean((W_enc_after - W_enc_before) ** 2))
    dec_drift = float(np.mean((W_dec_after - W_dec_before) ** 2))

    print(f"  Encoder weight drift (MSE): {enc_drift:.8f}")
    print(f"  Decoder weight drift (MSE): {dec_drift:.8f}")
    print(f"  Adaptations:                {engine._adapt_count}")
    stable = enc_drift < 0.01 and dec_drift < 0.01
    print(f"  Weights stable:             {'YES' if stable else 'NO (catastrophic drift)'}")
    assert stable, "Weight drift should be minimal"
    return {"enc_drift": enc_drift, "dec_drift": dec_drift, "stable": stable}


def test_attack_detection_preserved():
    """After adaptation on benign traffic, attack frames still flagged."""
    banner("Step 2c: Attack detection preserved after adaptation")
    bus = EventBus()
    engine = CNNEngine(bus, adapt_lr=1e-4, adapt_threshold=0.5)

    src = "10.0.0.3"
    src_a = "10.0.0.4"

    # 300 benign frames to adapt
    for i in range(300):
        pkt = make_pkt(
            bytes_in=150 + i % 50,
            bytes_out=75 + i % 25,
            rate_hz=200 + i,
            entropy=0.25 + (i % 20) * 0.005,
        )
        engine.process_event({
            "payload": pkt, "frame_id": i, "source": src,
            "event_type": "NetworkPacket",
        })

    # Now feed attack-like frames from different source
    attack_gate = []
    for i in range(10):
        pkt = make_pkt(
            bytes_in=50000, bytes_out=50000,
            port_dst=4444, rate_hz=50000,
            entropy=0.95, flags=0x1F,
        )
        result = engine.process_event({
            "payload": pkt, "frame_id": 1000 + i,
            "source": src_a, "event_type": "NetworkPacket",
        })
        attack_gate.append(result.get("is_attack_prob", 0))

    avg_gate = np.mean(attack_gate) if attack_gate else 0
    still_detected = avg_gate > 0.5
    print(f"  Avg GateCNN output after adapt: {avg_gate:.2f}")
    print(f"  Attack still flagged:           {'YES' if still_detected else 'NO (gate confused)'}")
    assert still_detected, "Attack should still be flagged after adaptation"


def test_no_adapt_on_attack():
    """Adaptation should NOT happen on high-anomaly frames."""
    banner("Step 2d: No adaptation on attack frames")
    bus = EventBus()
    engine = CNNEngine(bus, adapt_lr=1e-4, adapt_threshold=0.3)

    W_before = engine.autoencoder.enc1.W.copy()
    src = "10.0.0.5"

    for i in range(50):
        pkt = make_pkt(
            bytes_in=50000, bytes_out=50000, rate_hz=99999,
            entropy=0.99, flags=0x3F,
        )
        engine.process_event({
            "payload": pkt, "frame_id": i, "source": src,
            "event_type": "NetworkPacket",
        })

    W_after = engine.autoencoder.enc1.W
    drift = float(np.mean((W_after - W_before) ** 2))
    # With threshold=0.3 and highly anomalous traffic, should have ~0 adaptations
    print(f"  Adaptations on attack traffic: {engine._adapt_count}")
    print(f"  Weight drift:                  {drift:.8f}")
    assert drift < 0.01, "Weights should not drift on attack traffic"
    return {"adapt_count": engine._adapt_count, "drift": drift}


def test_adaptation_speed():
    """Measure how many benign frames needed to see error reduction."""
    banner("Step 2e: Adaptation speed profile")
    bus = EventBus()
    engine = CNNEngine(bus, adapt_lr=2e-4, adapt_threshold=0.5)

    src = "10.0.0.6"
    window = 20
    rolling = []
    for i in range(200):
        pkt = make_pkt(bytes_in=300 + i % 60, bytes_out=150 + i % 30,
                       rate_hz=400 + i * 3)
        result = engine.process_event({
            "payload": pkt, "frame_id": i, "source": src,
            "event_type": "NetworkPacket",
        })
        rolling.append(result.get("recon_error", 0))
        if len(rolling) > window:
            rolling.pop(0)
        if i + 1 == 50:
            e50 = np.mean(rolling)
        if i + 1 == 200:
            e200 = np.mean(rolling)

    print(f"  Avg recon err @ frame 50:  {e50:.6f}")
    print(f"  Avg recon err @ frame 200: {e200:.6f}")
    print(f"  Change:                    {(e50-e200)/max(e50,1e-9)*100:.1f}%")
    assert e200 <= e50 * 1.1, "Error should not increase significantly"
    return {"err_50": e50, "err_200": e200}


def main():
    t0 = time.time()

    print("=" * 70)
    print("  ONLINE ADAPTATION — Validation Suite")
    print("=" * 70)

    r1 = test_adaptation_reduces_error()
    r2 = test_weight_stability()
    r3 = test_attack_detection_preserved()
    r4 = test_no_adapt_on_attack()
    r5 = test_adaptation_speed()

    print(f"\n{'='*70}")
    print(f"  SUMMARY")
    print(f"{'='*70}")
    if r1:
        print(f"  Error reduction:             {r1.get('reduction_pct', 0):+.1f}%")
    if r2:
        print(f"  Weight drift (enc/dec):      {r2.get('enc_drift', 0):.6f} / {r2.get('dec_drift', 0):.6f}")
        print(f"  Weights stable:              {r2.get('stable', False)}")
    if r3 is not None:
        print(f"  Attack anomaly after adapt:  {r3.get('avg_attack_anomaly', 0):.4f}")
        print(f"  Attack still detected:       {r3.get('still_detected', False)}")
    else:
        print(f"  Attack detection preserved:  PASSED (assert)")
    if r4:
        print(f"  Adapt on attack frames:      {r4.get('adapt_count', 0)}")
    if r5:
        print(f"  Error @50→@200:              {r5.get('err_50', 0):.6f} → {r5.get('err_200', 0):.6f}")
    print(f"  Elapsed: {time.time()-t0:.1f}s")
    print(f"{'='*70}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
