"""
Full IDS pipeline lifecycle statistics with realistic network stream simulation.

Generates a mixed stream of ~1000 events across 15 source IPs:
  - 10 benign IPs: web browsing, DNS, API, file transfer
  -  5 attack IPs: DoS, PortScan, BruteForce, C2, Ransomware

Measures per-stage latency, detection metrics, confusion matrix,
anomaly signal distributions, and adaptation behavior.
"""
import os, sys, time, math, json
import numpy as np
from collections import defaultdict, deque
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from event_bus import EventBus
from cnn.cnn_engine import CNNEngine
from rnn.rnn_engine import RNNEngine
from decoder.decoder_engine import HybridDecoder
from database.db_engine import DatabaseEngine

SEP = "─" * 70

# ── Traffic profiles ──────────────────────────────────────────────────────────
BENIGN_PROFILES = {
    "web":   {"port_dst": 80,  "protocol": 6,  "flags": 0x10, "entropy": 0.3,
              "bytes_in": 500, "bytes_out": 200, "rate_hz": 50},
    "dns":   {"port_dst": 53,  "protocol": 17, "flags": 0x00, "entropy": 0.5,
              "bytes_in": 60,  "bytes_out": 60,  "rate_hz": 10},
    "api":   {"port_dst": 443, "protocol": 6,  "flags": 0x18, "entropy": 0.4,
              "bytes_in": 300, "bytes_out": 800, "rate_hz": 30},
    "file":  {"port_dst": 443, "protocol": 6,  "flags": 0x18, "entropy": 0.2,
              "bytes_in": 200, "bytes_out": 5000, "rate_hz": 100},
}

ATTACK_PROFILES = {
    "dos":       {"port_dst": 80,  "protocol": 6,  "flags": 0x02, "entropy": 0.1,
                  "bytes_in": 40,  "bytes_out": 0,   "rate_hz": 10000},
    "portscan":  {"port_dst": 0,   "protocol": 6,  "flags": 0x02, "entropy": 0.2,
                  "bytes_in": 40,  "bytes_out": 0,   "rate_hz": 500},
    "bruteforce":{"port_dst": 22,  "protocol": 6,  "flags": 0x18, "entropy": 0.6,
                  "bytes_in": 100, "bytes_out": 50,  "rate_hz": 200},
    "c2":        {"port_dst": 8443,"protocol": 6,  "flags": 0x18, "entropy": 0.9,
                  "bytes_in": 100, "bytes_out": 200, "rate_hz": 5},
    "ransomware":{"port_dst": 445, "protocol": 6,  "flags": 0x18, "entropy": 0.95,
                  "bytes_in": 1000,"bytes_out": 50000, "rate_hz": 5000},
}

ATTACK_CLASSES = {
    "dos":       "DoS/DDoS",
    "portscan":  "PortScan",
    "bruteforce":"BruteForce/CredentialStuffing",
    "c2":        "EncryptedC2/Exfiltration",
    "ransomware":"FileSystemAnomaly/Ransomware",
}


def make_event(source, profile, frame_id, entropy_jitter=0.0, port_override=None):
    p = profile.copy()
    e = p["entropy"] + np.random.randn() * entropy_jitter
    p["entropy"] = max(0.0, min(1.0, e))
    if port_override is not None:
        p["port_dst"] = port_override
    return {
        "payload": p,
        "frame_id": frame_id,
        "source": source,
        "destination": "10.0.0.1",
        "event_type": "NetworkPacket",
    }


def generate_stream(n_benign=900, n_attack=100, seed=42):
    """Generate a deterministic mixed stream of benign + attack events."""
    rng = np.random.RandomState(seed)

    benign_ips = [f"10.0.0.{i}" for i in range(2, 12)]       # 10 benign IPs
    attack_ips = [f"192.168.1.{i}" for i in range(2, 7)]      # 5 attack IPs
    profiles = ["web", "dns", "api", "file"]
    attack_types = ["dos", "portscan", "bruteforce", "c2", "ransomware"]

    events = []
    frame = 0

    # Benign background
    for i in range(n_benign):
        src = benign_ips[i % len(benign_ips)]
        prof = profiles[i % len(profiles)]
        ev = make_event(src, BENIGN_PROFILES[prof], frame,
                        entropy_jitter=0.05)
        ev["metadata"] = {"is_attack": False, "attack_class": "benign"}
        events.append(ev)
        frame += 1

    # Attack events — inject at deterministic positions with unique IPs
    atk_positions = np.linspace(0, n_benign, n_attack + 2)[1:-1].astype(int)
    for i, pos in enumerate(atk_positions):
        at = attack_types[i % len(attack_types)]
        src = attack_ips[i % len(attack_ips)]
        prof = ATTACK_PROFILES[at]

        # Vary the attack slightly
        p_override = None
        if at == "portscan":
            p_override = int(rng.choice([22, 53, 80, 443, 8080, 8443, 3389, 445, 3306]))

        ev = make_event(src, prof, int(pos), port_override=p_override,
                        entropy_jitter=0.05)
        ev["metadata"] = {"is_attack": True, "attack_class": ATTACK_CLASSES[at]}
        events[int(pos)] = ev

    return events, benign_ips, attack_ips


class LifecycleStats:
    """Collects comprehensive lifecycle metrics across all pipeline stages."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.stage_latency = defaultdict(list)
        self.gate_probs = {"benign": [], "attack": []}
        self.recon_errs = {"benign": [], "attack": []}
        self.pred_errs = {"benign": [], "attack": []}
        self.rollout_errs = {"benign": [], "attack": []}
        self.scores = {"benign": [], "attack": []}
        self.decisions = []
        self.embeddings = []
        self.anomaly_combined = {"benign": [], "attack": []}
        self.cnn_is_attack = {"benign": [], "attack": []}
        self.atk_classes_pred = []
        self.atk_classes_true = []
        self.confusion = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
        self.per_class = defaultdict(lambda: {"TP": 0, "FP": 0, "FN": 0, "total": 0})
        self.adapt_count = 0
        self.corr_scores = []
        self.campaigns = []
        self.event_count = 0
        self.pipeline_start = 0.0
        self.pipeline_end = 0.0

    def log_cnn(self, is_attack, result, dt):
        self.stage_latency["cnn"].append(dt)
        key = "attack" if is_attack else "benign"
        self.gate_probs[key].append(result.get("is_attack_prob", 0))
        self.recon_errs[key].append(result.get("recon_error", 0))
        self.pred_errs[key].append(result.get("pred_error", 0))
        self.rollout_errs[key].append(result.get("rollout_error", 0))
        self.anomaly_combined[key].append(result.get("anomaly_combined", 0))
        self.embeddings.append(result.get("feature_vector", []))
        self.cnn_is_attack[key].append(result.get("is_attack_prob", 0) > 0.5)

    def log_decoder(self, is_attack, true_class, result, dt):
        self.stage_latency["decoder"].append(dt)
        fused = result.get("confidence", 0)
        self.scores["attack" if is_attack else "benign"].append(fused)
        dec = result.get("decision", "Ignore")
        pred_class = result.get("attack_class", "none")
        self.decisions.append(dec)
        self.atk_classes_pred.append(pred_class)
        self.atk_classes_true.append(true_class)
        self.corr_scores.append(result.get("corr_score", 0))
        self.campaigns.append(result.get("campaign_id", ""))
        self.event_count += 1

        if is_attack:
            if dec in ("Alert", "Block", "Escalate"):
                self.confusion["TP"] += 1
                self.per_class[true_class]["TP"] += 1
            else:
                self.confusion["FN"] += 1
                self.per_class[true_class]["FN"] += 1
            self.per_class[true_class]["total"] += 1
        else:
            if dec in ("Alert", "Block", "Escalate"):
                self.confusion["FP"] += 1
                self.per_class[pred_class]["FP"] += 1
            else:
                self.confusion["TN"] += 1

    def report(self):
        print(f"\n{SEP}")
        print("  IDS LIFECYCLE STATISTICS — Full Pipeline Report")
        print(SEP)

        elapsed = self.pipeline_end - self.pipeline_start
        total = self.event_count

        # ── 1. Throughput ──
        print(f"\n  1. THROUGHPUT & LATENCY")
        print(f"     Events processed:   {total}")
        print(f"     Wall time:          {elapsed:.2f}s")
        print(f"     Throughput:         {total/max(elapsed, 0.001):.0f} ev/s")
        for stage, times in self.stage_latency.items():
            avg = np.mean(times) * 1e6
            p99 = np.percentile(times, 99) * 1e6
            print(f"     {stage:20s}  avg={avg:.0f}us  p99={p99:.0f}us")

        # ── 2. Confusion Matrix ──
        C = self.confusion
        acc = (C["TP"] + C["TN"]) / max(total, 1)
        prec = C["TP"] / max(C["TP"] + C["FP"], 1)
        rec = C["TP"] / max(C["TP"] + C["FN"], 1)
        f1 = 2 * prec * rec / max(prec + rec, 1e-9)
        fpr = C["FP"] / max(C["FP"] + C["TN"], 1)

        print(f"\n  2. DETECTION (decision Alert/Block/Escalate vs Ignore/Log)")
        print(f"     TP={C['TP']}  TN={C['TN']}  FP={C['FP']}  FN={C['FN']}")
        print(f"     Accuracy:    {acc*100:.1f}%")
        print(f"     Precision:   {prec*100:.1f}%")
        print(f"     Recall:      {rec*100:.1f}%")
        print(f"     F1 Score:    {f1:.3f}")
        print(f"     FPR:         {fpr*100:.2f}%")

        # ── 3. Per-class breakdown ──
        print(f"\n  3. PER-CLASS DETECTION")
        print(f"     {'Class':30s} {'Total':>6s} {'TP':>6s} {'FP':>6s} {'FN':>6s} {'TPR':>6s}")
        for cls in sorted(self.per_class.keys()):
            s = self.per_class[cls]
            tpr = s["TP"] / max(s["TP"] + s["FN"], 1)
            print(f"     {cls:30s} {s['total']:6d} {s['TP']:6d} {s['FP']:6d} {s['FN']:6d} {tpr*100:5.1f}%")

        # ── 4. GateCNN / Anomaly Signal Distributions ──
        print(f"\n  4. ANOMALY SIGNAL DISTRIBUTIONS (mean ± std)")
        for signal, data_key in [
            ("GateCNN prob", "gate_probs"),
            ("Recon error", "recon_errs"),
            ("Pred error", "pred_errs"),
            ("Rollout error", "rollout_errs"),
            ("Anomaly combined", "anomaly_combined"),
            ("Decoder fused score", "scores"),
        ]:
            ben = getattr(self, data_key, {}).get("benign", [])
            atk = getattr(self, data_key, {}).get("attack", [])
            if ben:
                bm, bs = np.mean(ben), np.std(ben)
                am, as_ = np.mean(atk), np.std(atk)
                sep = (am - bm) / max(bm, 1e-9)
                print(f"     {signal:25s}  benign={bm:.4f}±{bs:.4f}  "
                      f"attack={am:.4f}±{as_:.4f}  sep={sep:.1f}x")

        # ── 5. Decision distribution ──
        print(f"\n  5. DECISION DISTRIBUTION")
        dec_counts = defaultdict(int)
        for d in self.decisions:
            dec_counts[d] += 1
        for d in ["Ignore", "Log", "Alert", "Block", "Escalate"]:
            n = dec_counts.get(d, 0)
            pct = n / max(total, 1) * 100
            print(f"     {d:15s}  {n:4d}  ({pct:.1f}%)")

        # ── 6. Online adaptation ──
        print(f"\n  6. ONLINE ADAPTATION")
        print(f"     Adaptations performed:  {self.adapt_count}")

        # ── 7. Correlation ──
        print(f"\n  7. CORRELATION ENGINE")
        active_camps = len(set(c for c in self.campaigns if c))
        mean_corr = np.mean(self.corr_scores) if self.corr_scores else 0
        print(f"     Active campaigns:      {active_camps}")
        print(f"     Mean corr score:        {mean_corr:.4f}")
        print(f"     Events with corr>0:     {sum(1 for c in self.corr_scores if c > 0)}")

        # ── 8. ROC AUC (approximate via signal separation) ──
        print(f"\n  8. SIGNAL QUALITY (approximate AUC from separation)")
        for signal, data_key in [
            ("GateCNN prob", "gate_probs"),
            ("Recon error", "recon_errs"),
            ("Pred error", "pred_errs"),
            ("Rollout error", "rollout_errs"),
            ("Anomaly combined", "anomaly_combined"),
        ]:
            ben = getattr(self, data_key, {}).get("benign", [])
            atk = getattr(self, data_key, {}).get("attack", [])
            if ben and atk:
                all_scores = np.array(ben + atk)
                labels = np.array([0]*len(ben) + [1]*len(atk))
                auc = _fast_auc(labels, all_scores)
                print(f"     {signal:25s}  AUC={auc:.4f}")

        print(f"\n{SEP}\n")

    def print_summary_dict(self):
        C = self.confusion
        total = self.event_count
        acc = (C["TP"] + C["TN"]) / max(total, 1)
        prec = C["TP"] / max(C["TP"] + C["FP"], 1)
        rec = C["TP"] / max(C["TP"] + C["FN"], 1)
        f1 = 2 * prec * rec / max(prec + rec, 1e-9)
        return {
            "events": total,
            "throughput_ev_s": total / max(self.pipeline_end - self.pipeline_start, 0.001),
            "accuracy": acc,
            "precision": prec,
            "recall": rec,
            "f1": f1,
            "TP": C["TP"], "TN": C["TN"], "FP": C["FP"], "FN": C["FN"],
            "adapt_count": self.adapt_count,
            "per_class": dict(self.per_class),
        }


def _fast_auc(y_true, y_scores):
    """Compute AUC-ROC via trapezoidal rule."""
    n_pos = y_true.sum()
    n_neg = len(y_true) - n_pos
    if n_pos == 0 or n_neg == 0:
        return 0.5
    order = np.argsort(-y_scores)
    y_true_s = y_true[order]
    n_pos_total = n_pos
    fp, tp = 0, 0
    auc = 0.0
    fp_prev, tp_prev = 0.0, 0.0
    for i in range(len(y_true_s)):
        if y_true_s[i] == 1:
            tp += 1
        else:
            fp += 1
        if i == len(y_true_s) - 1 or y_scores[order[i]] != y_scores[order[i+1]]:
            auc += (fp - fp_prev) * (tp + tp_prev) / 2.0
            fp_prev, tp_prev = fp, tp
    auc = auc / (n_neg * n_pos_total) if n_neg * n_pos_total > 0 else 0.5
    return auc


# ── Test Functions ────────────────────────────────────────────────────────────

def collect_pipeline_stats(events, cnn, rnn, decoder, db):
    """Run the full pipeline on a stream and collect lifecycle stats."""
    stats = LifecycleStats()
    stats.pipeline_start = time.time()

    for i, ev in enumerate(events):
        is_attack = ev.get("metadata", {}).get("is_attack", False)
        true_class = ev.get("metadata", {}).get("attack_class", "benign")

        t0 = time.perf_counter()
        cnn_out = cnn.process_event(ev)
        stats.log_cnn(is_attack, cnn_out, time.perf_counter() - t0)

        t0 = time.perf_counter()
        rnn_out = rnn.process_features(cnn_out)
        stats.stage_latency["rnn"].append(time.perf_counter() - t0)

        t0 = time.perf_counter()
        db_mem = db.retrieve_memory(
            embedding=cnn_out["feature_vector"],
            source=ev.get("source", ""),
            destination=ev.get("destination", ""),
            port_dst=cnn_out.get("port_dst", 0),
            frame_id=ev.get("frame_id", i),
        )
        stats.stage_latency["retrieval"].append(time.perf_counter() - t0)

        t0 = time.perf_counter()
        dec_out = decoder.decode(cnn_out, rnn_out, db_mem["retrieved"])
        stats.log_decoder(is_attack, true_class, dec_out, time.perf_counter() - t0)

        db.log_prediction(dec_out)

    stats.pipeline_end = time.time()
    stats.adapt_count = cnn._adapt_count

    return stats


def test_lifecycle():
    """Full lifecycle: generate stream → run pipeline → collect stats."""
    print(f"\n{SEP}")
    print("  GENERATING REALISTIC NETWORK STREAM")
    print(SEP)
    events, benign_ips, attack_ips = generate_stream(n_benign=900, n_attack=100)

    n_benign = sum(1 for e in events if not e["metadata"]["is_attack"])
    n_attack = sum(1 for e in events if e["metadata"]["is_attack"])
    n_attack_ips = len(set(e["source"] for e in events if e["metadata"]["is_attack"]))
    n_benign_ips = len(set(e["source"] for e in events if not e["metadata"]["is_attack"]))

    print(f"  Total events:         {len(events)}")
    print(f"  Benign:               {n_benign}")
    print(f"  Attack:               {n_attack}")
    print(f"  Benign IPs:           {n_benign_ips}")
    print(f"  Attack IPs:           {n_attack_ips}")
    attack_counts = defaultdict(int)
    for e in events:
        if e["metadata"]["is_attack"]:
            attack_counts[e["metadata"]["attack_class"]] += 1
    print(f"  Attack types:         {dict(attack_counts)}")

    bus = EventBus()
    cnn = CNNEngine(bus, adapt_lr=1e-4, adapt_threshold=0.3)
    rnn = RNNEngine(bus)
    decoder = HybridDecoder(bus)
    db = DatabaseEngine(bus)

    print(f"\n{SEP}")
    print("  RUNNING PIPELINE...")
    print(SEP)
    t0 = time.time()

    stats = collect_pipeline_stats(events, cnn, rnn, decoder, db)

    elapsed = time.time() - t0
    print(f"\n  Pipeline completed in {elapsed:.2f}s")

    stats.report()
    return stats


def test_lifecycle_with_validation():
    """Lifecycle test with validation enabled."""
    print(f"\n{SEP}")
    print("  GENERATING NETWORK STREAM (with validation)")
    print(SEP)
    events, _, _ = generate_stream(n_benign=600, n_attack=60)

    bus = EventBus()
    cnn = CNNEngine(bus, adapt_lr=1e-4, adapt_threshold=0.3)
    rnn = RNNEngine(bus)
    decoder = HybridDecoder(bus)
    db = DatabaseEngine(bus)

    from validation.training_validator import TrainingValidator
    validator = TrainingValidator(bus, db=db, output_dir="/tmp/val_test")

    print(f"\n{SEP}")
    print("  RUNNING PIPELINE WITH VALIDATION...")
    print(SEP)

    stats = LifecycleStats()
    stats.pipeline_start = time.time()

    for i, ev in enumerate(events):
        is_attack = ev.get("metadata", {}).get("is_attack", False)
        true_class = ev.get("metadata", {}).get("attack_class", "benign")

        cnn_out = cnn.process_event(ev)
        stats.log_cnn(is_attack, cnn_out, 0)

        rnn_out = rnn.process_features(cnn_out)
        db_mem = db.retrieve_memory(
            embedding=cnn_out["feature_vector"],
            source=ev.get("source", ""),
            destination=ev.get("destination", ""),
            port_dst=cnn_out.get("port_dst", 0),
            frame_id=ev.get("frame_id", i),
        )
        dec_out = decoder.decode(cnn_out, rnn_out, db_mem["retrieved"])
        stats.log_decoder(is_attack, true_class, dec_out, 0)

        db.log_prediction(dec_out)

        if ev.get("metadata", {}).get("is_attack") is not None:
            validator.validate_and_correct({
                "is_attack": ev["metadata"]["is_attack"],
                "decision": dec_out["decision"],
                "attack_class": ev["metadata"]["attack_class"],
                "confidence": dec_out["confidence"],
                "feature_vector": cnn_out["feature_vector"],
                "source": ev.get("source", ""),
                "destination": ev.get("destination", ""),
                "port_dst": cnn_out.get("port_dst", 0),
                "protocol": cnn_out.get("protocol", 0),
                "flags": cnn_out.get("flags", 0),
                "rate_hz": cnn_out.get("rate_hz", 0.0),
                "timestamp": dec_out.get("timestamp", ""),
            })

    stats.pipeline_end = time.time()
    stats.adapt_count = cnn._adapt_count

    stats.report()
    val_metrics = validator.get_metrics()
    print(f"\n  VALIDATOR METRICS")
    print(f"     Accuracy:  {val_metrics.get('accuracy', 0)*100:.1f}%")
    print(f"     FPR:       {val_metrics.get('fpr', 0)*100:.2f}%")
    print(f"     FNR:       {val_metrics.get('fnr', 0)*100:.2f}%")
    print(f"     Events:    {val_metrics.get('total_events', 0)}")
    return stats


def test_signal_quality():
    """Isolate and rank each anomaly signal's detection quality."""
    print(f"\n{SEP}")
    print("  ANOMALY SIGNAL QUALITY BENCHMARK")
    print(SEP)

    rng = np.random.RandomState(42)
    n = 500

    # Generate synthetic embeddings: benign (smooth walk) vs attack (jumps)
    benign_emb = np.zeros((n, 64), dtype=np.float32)
    attack_emb = np.zeros((n, 64), dtype=np.float32)
    z = rng.randn(64).astype(np.float32) * 0.1
    for i in range(n):
        z = z + rng.randn(64).astype(np.float32) * 0.02
        benign_emb[i] = z
        if i % 5 == 0:
            z_j = z + rng.randn(64).astype(np.float32) * 0.3
            attack_emb[i] = z_j
        else:
            attack_emb[i] = benign_emb[i]

    from cnn.cnn_engine import TemporalPredictor, LatentRollout
    from training.train_weights import train_predictor, train_rollout

    predictor = TemporalPredictor()
    train_predictor(predictor, benign_emb[:400], lr=0.01, epochs=15)

    rollout = LatentRollout()
    train_rollout(rollout, benign_emb[:400], lr=0.01, epochs=15, wd=1e-5)

    labels = np.array([0]*n + [1]*n)

    pred_errs = np.array([
        predictor.pred_error(benign_emb[max(0,i-1)], benign_emb[i]) for i in range(n)
    ] + [
        predictor.pred_error(attack_emb[max(0,i-1)], attack_emb[i]) for i in range(n)
    ])

    ro_errs = np.array([
        rollout.rollout_error(benign_emb[max(0,i-1)], benign_emb[i]) for i in range(n)
    ] + [
        rollout.rollout_error(attack_emb[max(0,i-1)], attack_emb[i]) for i in range(n)
    ])

    # Naive recon: embedding - mean
    ben_mean = benign_emb.mean(axis=0)
    recon_errs = np.array([
        float(np.mean((benign_emb[i] - ben_mean)**2)) for i in range(n)
    ] + [
        float(np.mean((attack_emb[i] - ben_mean)**2)) for i in range(n)
    ])

    for name, scores in [("Recon (baseline)", recon_errs),
                          ("TemporalPredictor", pred_errs),
                          ("LatentRollout", ro_errs)]:
        auc = _fast_auc(labels, scores)
        ben_m = np.mean(scores[:n])
        atk_m = np.mean(scores[n:])
        sep = (atk_m - ben_m) / max(ben_m, 1e-9)
        print(f"     {name:20s}  AUC={auc:.4f}  sep={sep:.1f}x  "
              f"ben={ben_m:.6f}  atk={atk_m:.6f}")

    print()


def main():
    print("=" * 70)
    print("  IDS LIFECYCLE STATISTICS — Full Validation Suite")
    print("=" * 70)

    t0 = time.time()

    s1 = test_lifecycle()
    s2 = test_lifecycle_with_validation()
    test_signal_quality()

    print("=" * 70)
    print("  FINAL SUMMARY")
    print("=" * 70)
    if s1:
        d = s1.print_summary_dict()
        print(f"  Lifecycle test:        {d['events']} events, "
              f"acc={d['accuracy']*100:.1f}% f1={d['f1']:.3f}, "
              f"TP={d['TP']} FP={d['FP']} FN={d['FN']}")
    if s2:
        d = s2.print_summary_dict()
        print(f"  Validation test:       {d['events']} events, "
              f"acc={d['accuracy']*100:.1f}% f1={d['f1']:.3f}")

    print(f"  Elapsed: {time.time()-t0:.1f}s")
    print("=" * 70)


if __name__ == "__main__":
    main()
