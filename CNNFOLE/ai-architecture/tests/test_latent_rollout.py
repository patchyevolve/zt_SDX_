"""
Test latent rollout — residual MLP for "what-if" trajectory simulation.

Measures:
  - Rollout error drops after training on benign sequences
  - Rollout error rises on anomalous transitions
  - Multi-step rollout produces stable trajectories
  - Engine integration: rollout_error in output
"""
import os
import sys
import time

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cnn.cnn_engine import CNNEngine, LatentRollout
from event_bus import EventBus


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


def test_rollout_training():
    """After training on benign pairs, rollout error should be low."""
    banner("Step 3a: Rollout training — error on benign pairs")
    rng = np.random.RandomState(42)
    # Generate smooth trajectory (benign-like)
    z = np.zeros((500, 64), dtype=np.float32)
    z[0] = rng.randn(64) * 0.1
    for i in range(1, 500):
        z[i] = z[i-1] + rng.randn(64) * 0.01

    rollout = LatentRollout()

    # Measure error BEFORE training
    err_before = float(np.mean([
        rollout.rollout_error(z[i], z[i+1]) for i in range(0, 499, 2)
    ]))

    # Train on first 400 pairs
    from training.train_weights import train_rollout
    train_rollout(rollout, z[:400], lr=0.01, epochs=25, wd=1e-5)

    # Measure error AFTER training on held-out 100 pairs
    err_after = float(np.mean([
        rollout.rollout_error(z[i], z[i+1]) for i in range(400, 499, 2)
    ]))

    print(f"  Rollout error before training: {err_before:.6f}")
    print(f"  Rollout error after training:  {err_after:.6f}")
    print(f"  Reduction:                     {(err_before-err_after)/max(err_before,1e-9)*100:.1f}%")
    assert err_after < err_before, "Rollout error should decrease after training"
    return {"err_before": err_before, "err_after": err_after}


def test_rollout_detects_jumps():
    """Rollout error should spike on abrupt (attack-like) transitions."""
    banner("Step 3b: Rollout detects anomalous transitions")
    rng = np.random.RandomState(42)
    z_smooth = np.zeros((300, 64), dtype=np.float32)
    z_smooth[0] = rng.randn(64) * 0.1
    for i in range(1, 300):
        z_smooth[i] = z_smooth[i-1] + rng.randn(64) * 0.01

    rollout = LatentRollout()
    from training.train_weights import train_rollout
    train_rollout(rollout, z_smooth[:200], lr=0.01, epochs=20, wd=1e-5)

    # Normal transition error
    normal_err = rollout.rollout_error(z_smooth[250], z_smooth[251])

    # Anomalous transition: large random jump
    z_jump = z_smooth[250] + rng.randn(64) * 0.5
    jump_err = rollout.rollout_error(z_smooth[250], z_jump)

    ratio = jump_err / max(normal_err, 1e-9)
    print(f"  Normal transition error:     {normal_err:.6f}")
    print(f"  Jump transition error:       {jump_err:.6f}")
    print(f"  Separation ratio:            {ratio:.1f}x")
    assert ratio > 2.0, f"Rollout should separate jumps (ratio={ratio:.1f})"
    return {"normal_err": normal_err, "jump_err": jump_err, "ratio": ratio}


def test_multi_step_stability():
    """Multi-step rollouts should not diverge to infinity."""
    banner("Step 3c: Multi-step rollout stability")
    rng = np.random.RandomState(42)
    z = np.zeros((200, 64), dtype=np.float32)
    z[0] = rng.randn(64) * 0.1
    for i in range(1, 200):
        z[i] = z[i-1] + rng.randn(64) * 0.01

    rollout = LatentRollout()
    from training.train_weights import train_rollout
    train_rollout(rollout, z[:150], lr=0.01, epochs=20, wd=1e-5)

    traj = rollout.multi_step(z[150], steps=10)
    norms = [float(np.linalg.norm(t)) for t in traj]
    print(f"  Starting norm:  {norms[0]:.4f}")
    print(f"  Max norm:       {max(norms):.4f}")
    print(f"  Final norm:     {norms[-1]:.4f}")
    stable = max(norms) < norms[0] * 5
    assert stable, f"Rollout diverged (norms: {norms[0]:.4f} -> {max(norms):.4f})"
    return {"norms": norms}


def test_rollout_engine_integration():
    """CNNEngine should produce rollout_error in its output."""
    banner("Step 3d: Engine integration — rollout_error in output")
    bus = EventBus()
    engine = CNNEngine(bus)

    src = "10.0.0.1"
    results = []
    for i in range(5):
        pkt = make_pkt(
            bytes_in=100 + i, bytes_out=50 + i,
            rate_hz=100 + i, entropy=0.2,
        )
        result = engine.process_event({
            "payload": pkt, "frame_id": i, "source": src,
            "event_type": "NetworkPacket",
        })
        results.append(result)

    first_err = results[0].get("rollout_error", -1)
    second_err = results[1].get("rollout_error", -1)
    print(f"  rollout_error (event 0): {first_err}")
    print(f"  rollout_error (event 1): {second_err}")
    assert "rollout_error" in results[0], "Missing rollout_error in output"
    return {"first": first_err, "second": second_err}


def main():
    t0 = time.time()

    print("=" * 70)
    print("  LATENT ROLLOUT — Validation Suite")
    print("=" * 70)

    r1 = test_rollout_training()
    r2 = test_rollout_detects_jumps()
    r3 = test_multi_step_stability()
    r4 = test_rollout_engine_integration()

    print(f"\n{'='*70}")
    print(f"  SUMMARY")
    print(f"{'='*70}")
    if r1:
        print(f"  Training reduction:          {(r1.get('err_before',0)-r1.get('err_after',0))/max(r1.get('err_before',1e-9),1e-9)*100:.1f}%")
    if r2:
        print(f"  Jump separation ratio:       {r2.get('ratio', 0):.1f}x")
    if r3:
        print(f"  Multi-step stable:           {r3.get('norms', [0])[0]:.4f} -> {max(r3.get('norms', [0])):.4f}")
    if r4:
        print(f"  Engine integration:          rollout_error present")
    print(f"  Elapsed: {time.time()-t0:.1f}s")
    print(f"{'='*70}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
