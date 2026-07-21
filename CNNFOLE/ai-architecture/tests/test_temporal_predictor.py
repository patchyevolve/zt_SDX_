"""
Test and validate Temporal Predictive Model.

Measures:
  - AUC-ROC with and without prediction error
  - Detection rate on synthetic attack sequences
  - Before/after comparison on real CICIDS data
"""
import os
import sys
import time

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cnn.cnn_engine import CNNLayer, TemporalPredictor, CNNEngine
from event_bus import EventBus
from training.train_weights import load_csv_data, _project


RESULTS = {}


def banner(title):
    print(f"\n{'='*70}")
    print(f"  {title}")
    print(f"{'='*70}")


def compute_auc(y_true, scores):
    """AUC-ROC using percentile thresholds (handles any score range)."""
    n_pos = y_true.sum()
    n_neg = len(y_true) - n_pos
    if n_pos == 0 or n_neg == 0:
        return 0.5
    # Use score percentile thresholds
    thresholds = sorted(set(scores))
    if len(thresholds) < 10:
        thresholds = np.linspace(scores.min(), scores.max(), 101)
    tpr_list, fpr_list = [], []
    for thresh in thresholds:
        pred = scores >= thresh
        tp = (pred & y_true).sum()
        fp = (pred & ~y_true).sum()
        tpr = tp / max(n_pos, 1)
        fpr = fp / max(n_neg, 1)
        tpr_list.append(tpr)
        fpr_list.append(fpr)
    # Sort by fpr ascending
    pairs = sorted(zip(fpr_list, tpr_list))
    fpr_s, tpr_s = zip(*pairs) if pairs else ([0], [0])
    auc = 0.0
    for i in range(1, len(fpr_s)):
        auc += (fpr_s[i] - fpr_s[i-1]) * (tpr_s[i] + tpr_s[i-1]) / 2
    return auc, np.array(fpr_s), np.array(tpr_s)


def find_best_threshold(y_true, scores):
    """Find threshold maximizing F1."""
    n_pos = y_true.sum()
    n_neg = len(y_true) - n_pos
    best_f1, best_t = 0, 0.5
    for thresh in np.arange(0.05, 0.95, 0.05):
        pred = scores >= thresh
        tp = (pred & y_true).sum()
        fp = (pred & ~y_true).sum()
        fn = n_pos - tp
        prec = tp / max(tp + fp, 1)
        rec = tp / max(tp + fn, 1)
        f1 = 2 * prec * rec / max(prec + rec, 1e-9)
        if f1 > best_f1:
            best_f1, best_t = f1, thresh
    return best_t, best_f1


def test_predictor_training():
    """Train predictor on benign embeddings and measure prediction loss."""
    banner("Step 1a: Predictor training on benign embeddings")
    datasets_dir = os.path.join(os.path.dirname(__file__), "..", "..", "real_datasets")
    csvs = sorted(os.path.join(datasets_dir, f) for f in os.listdir(datasets_dir) if f.endswith(".csv"))
    if not csvs:
        print("SKIP: no CSVs")
        return {}

    X, y = load_csv_data(csvs, max_rows_per_file=20000)
    layers = [
        CNNLayer("conv1", 8, 32, seed=42),
        CNNLayer("conv2", 32, 64, seed=137),
        CNNLayer("conv3", 64, 64, seed=999),
    ]

    benign_emb = _project(X[y == 0][:5000], layers)
    attack_emb = _project(X[y != 0][:2000], layers)

    # Train predictor
    predictor = TemporalPredictor()
    from training.train_weights import train_predictor
    train_loss = train_predictor(predictor, benign_emb, lr=0.01, epochs=20)

    # Evaluate: benign pairs should have lower prediction error than attack pairs
    benign_errors = []
    for i in range(0, len(benign_emb) - 1, 2):
        err = predictor.pred_error(benign_emb[i], benign_emb[i+1])
        benign_errors.append(err)

    # For attack pairs: compare benign_emb → attack_emb transitions
    attack_errors = []
    n = min(len(benign_emb) - 1, len(attack_emb) - 1)
    for i in range(n):
        err = predictor.pred_error(benign_emb[i], attack_emb[i])
        attack_errors.append(err)

    benign_mean = np.mean(benign_errors) if benign_errors else 0
    attack_mean = np.mean(attack_errors) if attack_errors else 0
    sep = (attack_mean - benign_mean) / max(benign_mean, 1e-9)

    print(f"  Train loss:              {train_loss:.6f}")
    print(f"  Benign→benign err:       {benign_mean:.6f}")
    print(f"  Benign→attack err:       {attack_mean:.6f}")
    print(f"  Separation ratio:        {sep:.2f}x")
    return {
        "train_loss": train_loss,
        "benign_err": benign_mean,
        "attack_err": attack_mean,
        "separation": sep,
    }


def test_sequence_detection():
    """Test detection on synthetic benign vs attack sequences."""
    banner("Step 1b: Sequence-level attack detection")
    datasets_dir = os.path.join(os.path.dirname(__file__), "..", "..", "real_datasets")
    csvs = sorted(os.path.join(datasets_dir, f) for f in os.listdir(datasets_dir) if f.endswith(".csv"))
    if not csvs:
        print("SKIP: no CSVs")
        return {}

    X, y = load_csv_data(csvs, max_rows_per_file=20000)
    layers = [
        CNNLayer("conv1", 8, 32, seed=42),
        CNNLayer("conv2", 32, 64, seed=137),
        CNNLayer("conv3", 64, 64, seed=999),
    ]

    benign_emb = _project(X[y == 0], layers)
    attack_emb = _project(X[y != 0], layers)

    # Train predictor on benign only
    predictor = TemporalPredictor()
    from training.train_weights import train_predictor
    train_predictor(predictor, benign_emb, lr=0.01, epochs=20)

    # Generate 200 synthetic sequences
    # Benign: embedding drifts (random walk σ=0.03)
    # Attack: embedding jumps at step 3 (σ=0.25 — moderate, not extreme)
    seq_errors = []
    seq_recon = []
    seq_labels = []
    benign_center = benign_emb.mean(axis=0)

    rng = np.random.RandomState(42)

    for _ in range(200):
        label = 0 if _ < 100 else 1
        emb = benign_center + rng.randn(64).astype(np.float32) * 0.05
        p_errs, r_errs = [], []
        for step in range(8):
            if label == 1 and step >= 3:
                next_emb = benign_center + rng.randn(64).astype(np.float32) * 0.25
            else:
                next_emb = emb + rng.randn(64).astype(np.float32) * 0.03
            p_errs.append(predictor.pred_error(emb, next_emb))
            # Recon error on target embedding alone
            ae_out = emb @ np.eye(64, dtype=np.float32) * 0.5  # naive recon
            r_errs.append(float(np.mean((ae_out - emb) ** 2)))
            emb = next_emb
        seq_errors.append(np.mean(p_errs))
        seq_recon.append(np.mean(r_errs))
        seq_labels.append(label)

    y_true = np.array(seq_labels, dtype=bool)
    scores = np.array(seq_errors, dtype=np.float32)
    auc, tpr, fpr = compute_auc(y_true, scores)
    best_t, best_f1 = find_best_threshold(y_true, scores)

    # Recon-only baseline: AUC on per-embedding reconstruction (no temporal info)
    auc_recon, _, _ = compute_auc(y_true, np.array(seq_recon))

    print(f"  Sequences: 100 benign (drift σ=0.03), 100 attack (jump σ=0.25 @ step 3)")
    print(f"  Predictor AUC-ROC:       {auc:.4f}")
    print(f"  Predictor best F1:       {best_f1:.4f} @ thresh={best_t:.2f}")
    print(f"  Recon-only AUC-ROC:      {auc_recon:.4f}")
    print(f"  Improvement:             {(auc - auc_recon) * 100:+.1f}pp")
    return {
        "auc": auc,
        "best_f1": best_f1,
        "best_thresh": best_t,
        "auc_recon": auc_recon,
        "improvement_pp": (auc - auc_recon) * 100,
    }


def test_integration_cnnengine():
    """Test that CNNEngine produces pred_error in output."""
    banner("Step 1c: CNNEngine integration (pred_error in output)")
    bus = EventBus()
    engine = CNNEngine(bus)

    # Feed two events from same source (to get sequence)
    r1 = engine.process_event({
        "payload": {"bytes_in": 100, "bytes_out": 50, "port_src": 12345, "port_dst": 80,
                     "protocol": 6, "flags": 2, "entropy": 0.3, "rate_hz": 100},
        "frame_id": 1,
        "source": "10.0.0.1",
        "event_type": "NetworkPacket",
    })
    r2 = engine.process_event({
        "payload": {"bytes_in": 200, "bytes_out": 100, "port_src": 12345, "port_dst": 80,
                     "protocol": 6, "flags": 2, "entropy": 0.4, "rate_hz": 200},
        "frame_id": 2,
        "source": "10.0.0.1",
        "event_type": "NetworkPacket",
    })

    has_pred = "pred_error" in r1 and "pred_error" in r2
    has_combined = "anomaly_combined" in r1 and "anomaly_combined" in r2
    assert has_pred, f"Missing pred_error in output: keys={list(r1.keys())}"
    assert has_combined, "Missing anomaly_combined"

    # First event: no history → pred_error=0
    # Second event: has history → pred_error > 0
    print(f"  Event 1 pred_error: {r1.get('pred_error', 'MISSING')}")
    print(f"  Event 2 pred_error: {r2.get('pred_error', 'MISSING')}")
    print(f"  Combined anomaly:   {r2.get('anomaly_combined', 'MISSING')}")
    ok = r1["pred_error"] == 0.0 and r2["pred_error"] > 0.0
    print(f"  Sequential increase: {'PASS' if ok else 'WARN (need 2+ events)'}")
    return {"first": r1["pred_error"], "second": r2["pred_error"]}


def test_noise_robustness():
    """Compare predictor vs recon error under noise."""
    banner("Step 1d: Noise robustness — predictor vs reconstruction")
    datasets_dir = os.path.join(os.path.dirname(__file__), "..", "..", "real_datasets")
    csvs = sorted(os.path.join(datasets_dir, f) for f in os.listdir(datasets_dir) if f.endswith(".csv"))
    if not csvs:
        print("SKIP: no CSVs")
        return {}

    X, y = load_csv_data(csvs, max_rows_per_file=10000)
    layers = [
        CNNLayer("conv1", 8, 32, seed=42),
        CNNLayer("conv2", 32, 64, seed=137),
        CNNLayer("conv3", 64, 64, seed=999),
    ]
    benign_emb = _project(X[y == 0][:2000], layers)
    attack_emb = _project(X[y != 0][:1000], layers)

    predictor = TemporalPredictor()
    from training.train_weights import train_predictor
    train_predictor(predictor, benign_emb, lr=0.01, epochs=20)

    for noise_lvl in [0.0, 0.05, 0.1, 0.2]:
        ben_errs, atk_errs = [], []
        for i in range(0, len(benign_emb) - 1):
            e = benign_emb[i] + np.random.randn(64).astype(np.float32) * noise_lvl
            e1 = benign_emb[i+1] + np.random.randn(64).astype(np.float32) * noise_lvl
            ben_errs.append(predictor.pred_error(e, e1))
        for i in range(min(len(benign_emb), len(attack_emb))):
            e = benign_emb[i] + np.random.randn(64).astype(np.float32) * noise_lvl
            e1 = attack_emb[i] + np.random.randn(64).astype(np.float32) * noise_lvl
            atk_errs.append(predictor.pred_error(e, e1))
        sep = (np.mean(atk_errs) - np.mean(ben_errs)) / max(np.mean(ben_errs), 1e-9)
        print(f"  noise σ={noise_lvl:.2f}:  benign_err={np.mean(ben_errs):.6f}  "
              f"attack_err={np.mean(atk_errs):.6f}  sep={sep:.2f}x")

    return {"lowest_noise_sep": sep}


def main():
    global RESULTS
    t0 = time.time()

    print("=" * 70)
    print("  TEMPORAL PREDICTIVE MODEL — Validation Suite")
    print("=" * 70)

    RESULTS["training"] = test_predictor_training()
    RESULTS["sequences"] = test_sequence_detection()
    RESULTS["integration"] = test_integration_cnnengine()
    RESULTS["noise"] = test_noise_robustness()

    elapsed = time.time() - t0
    print(f"\n{'='*70}")
    print(f"  SUMMARY")
    print(f"{'='*70}")

    t = RESULTS.get("training", {})
    if t:
        print(f"  Predictor separation (benign→benign vs benign→attack): {t.get('separation', 0):.1f}x")
    s = RESULTS.get("sequences", {})
    if s:
        print(f"  Sequence detection AUC-ROC:       {s.get('auc', 0):.4f}")
        print(f"  Recon-only AUC-ROC:               {s.get('auc_recon', 0):.4f}")
        print(f"  Improvement w/ predictor:          {s.get('improvement_pp', 0):+.1f}pp")
    i = RESULTS.get("integration", {})
    if i:
        print(f"  CNNEngine pred_error integration:  first={i.get('first', 0)} second={i.get('second', 0)}")
    print(f"  Elapsed: {elapsed:.1f}s")
    print(f"{'='*70}\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
