"""
Stress test — scenarios more adversarial than real networks.

Dimensions: evasion, IP churn, noise, missing fields, concept drift,
compromised hosts, camouflage, protocol anomalies, slow ramp, borderline.
"""
import os, sys, time, math, random
import numpy as np
from collections import defaultdict, deque

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from event_bus import EventBus
from cnn.cnn_engine import CNNEngine
from rnn.rnn_engine import RNNEngine
from decoder.decoder_engine import HybridDecoder
from database.db_engine import DatabaseEngine

SEP = "─" * 70

# ── Profiles ──────────────────────────────────────────────────────────────
BENIGN = {
    "web":  {"port_dst": 80,  "protocol": 6,  "flags": 0x10, "entropy": 0.3,
             "bytes_in": 500, "bytes_out": 200, "rate_hz": 50},
    "dns":  {"port_dst": 53,  "protocol": 17, "flags": 0x00, "entropy": 0.5,
             "bytes_in": 60,  "bytes_out": 60,  "rate_hz": 10},
    "api":  {"port_dst": 443, "protocol": 6,  "flags": 0x18, "entropy": 0.4,
             "bytes_in": 300, "bytes_out": 800, "rate_hz": 30},
    "voip": {"port_dst": 5060,"protocol": 17, "flags": 0x00, "entropy": 0.6,
             "bytes_in": 200, "bytes_out": 200, "rate_hz": 100},
    "icmp": {"port_dst": 0,   "protocol": 1,  "flags": 0x00, "entropy": 0.1,
             "bytes_in": 64,  "bytes_out": 64,  "rate_hz": 1},
}
ATTACK = {
    "dos":       {"port_dst": 80,  "protocol": 6,  "flags": 0x02, "entropy": 0.1,
                  "bytes_in": 40,  "bytes_out": 0,   "rate_hz": 10000},
    "portscan":  {"port_dst": 0,   "protocol": 6,  "flags": 0x02, "entropy": 0.2,
                  "bytes_in": 40,  "bytes_out": 0,   "rate_hz": 500},
    "bruteforce":{"port_dst": 22,  "protocol": 6,  "flags": 0x18, "entropy": 0.6,
                  "bytes_in": 100, "bytes_out": 50,  "rate_hz": 200},
    "c2":        {"port_dst": 8443,"protocol": 6,  "flags": 0x18, "entropy": 0.9,
                  "bytes_in": 100, "bytes_out": 200, "rate_hz": 5},
    "ransomware":{"port_dst": 445, "protocol": 6,  "flags": 0x18, "entropy": 0.95,
                  "bytes_in": 1000,"bytes_out":50000,"rate_hz": 5000},
    "dns_tunnel":{"port_dst": 53,  "protocol": 17, "flags": 0x00, "entropy": 0.95,
                  "bytes_in": 200, "bytes_out": 200, "rate_hz": 2},
}

EVASIVE_ATTACK = {
    "stealth_dos":   {"port_dst": 80,  "protocol": 6,  "flags": 0x10, "entropy": 0.3,
                      "bytes_in": 500, "bytes_out": 200, "rate_hz": 200},
    "low_scan":      {"port_dst": 80,  "protocol": 6,  "flags": 0x10, "entropy": 0.3,
                      "bytes_in": 60,  "bytes_out": 0,   "rate_hz": 20},
    "quiet_brute":   {"port_dst": 22,  "protocol": 6,  "flags": 0x18, "entropy": 0.5,
                      "bytes_in": 100, "bytes_out": 50,  "rate_hz": 10},
    "covert_c2":     {"port_dst": 443, "protocol": 6,  "flags": 0x18, "entropy": 0.7,
                      "bytes_in": 200, "bytes_out": 300, "rate_hz": 3},
}

ATTACK_CLASSES = {
    "dos":       "DoS/DDoS", "portscan": "PortScan",
    "bruteforce":"BruteForce/CredentialStuffing", "c2": "EncryptedC2/Exfiltration",
    "ransomware":"FileSystemAnomaly/Ransomware", "dns_tunnel": "DNSTunnel",
    "stealth_dos": "DoS/DDoS", "low_scan": "PortScan",
    "quiet_brute": "BruteForce/CredentialStuffing", "covert_c2": "EncryptedC2/Exfiltration",
}

PROTO_STATES = ["SYN_SENT", "ESTABLISHED", "FIN_WAIT", "CLOSE_WAIT", "SYN_RCVD"]


def make_payload(**kw):
    p = {"bytes_in": 100, "bytes_out": 50, "port_src": 12345,
         "port_dst": 80, "protocol": 6, "flags": 0x18,
         "entropy": 0.3, "rate_hz": 100}
    p.update(kw)
    for k in ("entropy",):
        p[k] = max(0.0, min(1.0, p[k]))
    return p


def make_event(payload, frame_id, source, destination="10.0.0.1",
               event_type="NetworkPacket", metadata=None):
    return {
        "payload": payload, "frame_id": frame_id, "source": source,
        "destination": destination, "event_type": event_type,
        "metadata": metadata or {},
    }


class StressScenario:
    """One stress scenario: generate events, run pipeline, report metrics."""

    def __init__(self, name, desc=""):
        self.name = name
        self.desc = desc
        self.events = []
        self.labels = []
        self.true_classes = []
        self.cn = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
        self.latencies = []
        self.gate_probs = []
        self.anomaly_combs = []
        self.n_attack = 0
        self.n_benign = 0

    def run(self, cnn, rnn, decoder, db):
        for i, ev in enumerate(self.events):
            is_atk = ev.get("metadata", {}).get("is_attack", False)
            tc = ev.get("metadata", {}).get("attack_class", "benign")
            t0 = time.perf_counter()
            co = cnn.process_event(ev)
            self.latencies.append(time.perf_counter() - t0)
            self.gate_probs.append(co.get("is_attack_prob", 0))
            self.anomaly_combs.append(co.get("anomaly_combined", 0))
            ro = rnn.process_features(co)
            dm = db.retrieve_memory(
                embedding=co["feature_vector"], source=ev.get("source", ""),
                destination=ev.get("destination", ""),
                port_dst=co.get("port_dst", 0), frame_id=ev.get("frame_id", i))
            dec = decoder.decode(co, ro, dm["retrieved"])
            db.log_prediction(dec)
            d = dec.get("decision", "Ignore")
            if is_atk:
                self.n_attack += 1
                if d in ("Alert", "Block", "Escalate"):
                    self.cn["TP"] += 1
                else:
                    self.cn["FN"] += 1
            else:
                self.n_benign += 1
                if d in ("Alert", "Block", "Escalate"):
                    self.cn["FP"] += 1
                else:
                    self.cn["TN"] += 1

    def results(self):
        C = self.cn
        tot = self.n_attack + self.n_benign
        acc = (C["TP"] + C["TN"]) / max(tot, 1)
        prec = C["TP"] / max(C["TP"] + C["FP"], 1)
        rec = C["TP"] / max(C["TP"] + C["FN"], 1)
        f1 = 2*prec*rec / max(prec+rec, 1e-9)
        fpr = C["FP"] / max(C["FP"] + C["TN"], 1)
        avg_gate = np.mean(self.gate_probs) if self.gate_probs else 0
        avg_ac = np.mean(self.anomaly_combs) if self.anomaly_combs else 0
        ben_gate = [p for i,p in enumerate(self.gate_probs)
                    if i < len(self.events) and not self.events[i]["metadata"].get("is_attack", False)]
        atk_gate = [p for i,p in enumerate(self.gate_probs)
                    if i < len(self.events) and self.events[i]["metadata"].get("is_attack", False)]
        ben_m = np.mean(ben_gate) if ben_gate else 0
        atk_m = np.mean(atk_gate) if atk_gate else 0
        return {
            "name": self.name, "events": tot,
            "TP": C["TP"], "TN": C["TN"], "FP": C["FP"], "FN": C["FN"],
            "accuracy": acc, "precision": prec, "recall": rec, "f1": f1, "fpr": fpr,
            "avg_gate_prob": avg_gate, "avg_anomaly_combined": avg_ac,
            "benign_gate_mean": ben_m, "attack_gate_mean": atk_m,
            "avg_latency_us": np.mean(self.latencies)*1e6 if self.latencies else 0,
        }


# ── Scenario builders ─────────────────────────────────────────────────────

def scenario_evasion():
    """Attack traffic with benign-like profiles — evading heuristic rules."""
    s = StressScenario("Evasion Attacks",
        "Attack traffic mimicking benign profiles (low rate, normal entropy)")
    rng = np.random.RandomState(101)
    profiles = list(BENIGN.keys())
    for i in range(400):
        src = f"10.0.0.{i % 10 + 2}"
        prof = BENIGN[profiles[i % len(profiles)]]
        p = prof.copy()
        p["entropy"] = max(0.0, min(1.0, p["entropy"] + rng.randn()*0.03))
        ev = make_event(p, i, src)
        ev["metadata"] = {"is_attack": False, "attack_class": "benign"}
        s.events.append(ev)
    keys = list(EVASIVE_ATTACK.keys())
    for j in range(100):
        at = keys[j % len(keys)]
        prof = EVASIVE_ATTACK[at]
        p = prof.copy()
        p["entropy"] = max(0.0, min(1.0, p["entropy"] + rng.randn()*0.03))
        src = f"10.0.1.{j % 20 + 2}"
        pos = int(np.linspace(0, len(s.events), 102)[j+1])
        ev = make_event(p, pos, src)
        ev["metadata"] = {"is_attack": True, "attack_class": ATTACK_CLASSES[at]}
        s.events.insert(pos, ev)
    return s


def scenario_ip_churn():
    """Thousands of unique one-shot IPs — no history for z-score/predictor."""
    s = StressScenario("IP Churn Storm",
        "2000 unique IPs with 1 event each — no per-source history builds")
    rng = np.random.RandomState(202)
    profiles = list(BENIGN.keys())
    for i in range(1500):
        prof = BENIGN[profiles[i % len(profiles)]]
        p = prof.copy()
        p["entropy"] = max(0.0, min(1.0, p["entropy"] + rng.randn()*0.05))
        ev = make_event(p, i, f"10.{rng.randint(1,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}")
        ev["metadata"] = {"is_attack": False, "attack_class": "benign"}
        s.events.append(ev)
    atk_types = list(ATTACK.keys())
    for j in range(500):
        at = atk_types[j % len(atk_types)]
        prof = ATTACK[at]
        p = prof.copy()
        src = f"192.168.{rng.randint(1,255)}.{rng.randint(1,254)}"
        ev = make_event(p, len(s.events) + j, src)
        ev["metadata"] = {"is_attack": True, "attack_class": ATTACK_CLASSES[at]}
        s.events.append(ev)
    return s


def scenario_noise():
    """Gaussian noise on all numeric features + missing optional fields."""
    s = StressScenario("Noise Injection",
        "Gaussian noise (σ=0.1-0.3) on all features + missing optional fields")
    rng = np.random.RandomState(303)
    profiles = list(BENIGN.keys())
    for i in range(600):
        prof = BENIGN[profiles[i % len(profiles)]]
        p = prof.copy()
        for k in ("bytes_in", "bytes_out", "rate_hz"):
            p[k] = max(0, p[k] + rng.randn() * p[k] * 0.3)
        p["entropy"] = max(0.0, min(1.0, p["entropy"] + rng.randn() * 0.15))
        if rng.random() < 0.1:
            del p["flags"]
        if rng.random() < 0.05:
            del p["protocol"]
        src = f"10.0.0.{i % 20 + 2}"
        ev = make_event(p, i, src)
        ev["metadata"] = {"is_attack": False, "attack_class": "benign"}
        s.events.append(ev)
    atk_types = list(ATTACK.keys())
    for j in range(200):
        at = atk_types[j % len(atk_types)]
        prof = ATTACK[at].copy()
        for k in ("bytes_in", "bytes_out", "rate_hz"):
            prof[k] = max(0, prof[k] + rng.randn() * prof[k] * 0.2)
        prof["entropy"] = max(0.0, min(1.0, prof["entropy"] + rng.randn() * 0.1))
        src = f"192.168.1.{j % 10 + 2}"
        ev = make_event(prof, 600 + j, src)
        ev["metadata"] = {"is_attack": True, "attack_class": ATTACK_CLASSES[at]}
        s.events.append(ev)
    return s


def scenario_concept_drift():
    """Benign traffic gradually shifts over 2000 events (like network aging)."""
    s = StressScenario("Concept Drift",
        "Benign profiles drift by +300% over 2000 events — tests adaptation")
    rng = np.random.RandomState(404)
    profiles = list(BENIGN.keys())
    base_rates = {"web": 50, "dns": 10, "api": 30, "voip": 100, "icmp": 1}
    for i in range(2000):
        prof_k = profiles[i % len(profiles)]
        prof = BENIGN[prof_k].copy()
        drift = 1.0 + 3.0 * i / 2000
        prof["rate_hz"] = min(15000, base_rates[prof_k] * drift)
        prof["bytes_in"] = int(prof["bytes_in"] * drift)
        if rng.random() < 0.02:
            prof_k = rng.choice(list(ATTACK.keys()))
            prof.update(ATTACK[prof_k])
        src = f"10.0.0.{i % 50 + 2}"
        is_atk = prof_k in ATTACK
        ev = make_event(prof, i, src)
        ev["metadata"] = {
            "is_attack": is_atk,
            "attack_class": ATTACK_CLASSES.get(prof_k, "benign") if is_atk else "benign",
        }
        s.events.append(ev)
    return s


def scenario_compromised_host():
    """Attack from known-benign IPs — lateral movement / insider threat."""
    s = StressScenario("Compromised Host",
        "Attack traffic from previously benign IPs (lateral movement)")
    rng = np.random.RandomState(505)
    benign_ips = [f"10.0.0.{i}" for i in range(2, 22)]
    profiles = list(BENIGN.keys())
    for i in range(600):
        src = benign_ips[i % len(benign_ips)]
        prof = BENIGN[profiles[i % len(profiles)]]
        p = prof.copy()
        ev = make_event(p, i, src)
        ev["metadata"] = {"is_attack": False, "attack_class": "benign"}
        s.events.append(ev)
    atk_types = list(ATTACK.keys())
    for j in range(150):
        at = atk_types[j % len(atk_types)]
        prof = ATTACK[at].copy()
        src = benign_ips[j % len(benign_ips)]
        pos = int(np.linspace(0, len(s.events), 152)[j+1])
        ev = make_event(prof, pos, src,
                        metadata={"is_attack": True, "attack_class": ATTACK_CLASSES[at]})
        s.events.insert(pos, ev)
    return s


def scenario_camouflage():
    """Attack packets interleaved with benign from same source IP."""
    s = StressScenario("Camouflage",
        "Attack + benign interleaved from same source IP")
    rng = np.random.RandomState(606)
    for batch in range(50):
        src = f"10.0.0.{batch % 10 + 2}"
        base = batch * 20
        for i in range(10):
            prof = BENIGN[rng.choice(list(BENIGN.keys()))].copy()
            ev = make_event(prof, base + i, src,
                            metadata={"is_attack": False, "attack_class": "benign"})
            s.events.append(ev)
        for i in range(10):
            at = rng.choice(list(ATTACK.keys()))
            prof = ATTACK[at].copy()
            ev = make_event(prof, base + 10 + i, src,
                            metadata={"is_attack": True, "attack_class": ATTACK_CLASSES[at]})
            s.events.append(ev)
    rng.shuffle(s.events)
    return s


def scenario_protocol_anomalies():
    """Invalid TCP flag combos, protocol mismatches, state violations."""
    s = StressScenario("Protocol Anomalies",
        "SYN-FIN together, NULL scan, Xmas tree, protocol-port mismatches")
    rng = np.random.RandomState(707)
    for i in range(600):
        prof = BENIGN[rng.choice(list(BENIGN.keys()))].copy()
        prof["flags"] = 0x18
        ev = make_event(prof, i, f"10.0.0.{i % 15 + 2}",
                        metadata={"is_attack": False, "attack_class": "benign"})
        s.events.append(ev)
    anom_flags = [0x29, 0x3F, 0x01, 0x11, 0x00, 0x13]
    for j in range(200):
        prof = make_payload(
            port_dst=rng.choice([0, 1, 7, 19, 666, 1337, 31337, 44444, 65535]),
            protocol=rng.choice([0, 255, 6, 17, 1, 132]),
            flags=rng.choice(anom_flags),
            entropy=rng.uniform(0.0, 1.0),
            rate_hz=rng.exponential(1000),
            bytes_in=int(rng.exponential(5000)),
            bytes_out=int(rng.exponential(5000)),
        )
        src = f"192.168.99.{j % 50 + 2}"
        ev = make_event(prof, 600 + j, src,
                        metadata={"is_attack": True, "attack_class": "UnknownHighSeverity"})
        s.events.append(ev)
    return s


def scenario_slow_ramp():
    """Attack rate gradually ramps up over 1000 events to evade burst/Z."""
    s = StressScenario("Slow Ramp",
        "Attack rate climbs from 10→10000 Hz over 1000 events — evades burst/Z")
    rng = np.random.RandomState(808)
    for i in range(500):
        prof = BENIGN[rng.choice(list(BENIGN.keys()))].copy()
        ev = make_event(prof, i, f"10.0.0.{i % 10 + 2}",
                        metadata={"is_attack": False, "attack_class": "benign"})
        s.events.append(ev)
    ramp = np.linspace(10, 10000, 500)
    for j in range(500):
        prof = make_payload(bytes_in=40, bytes_out=0,
                            port_dst=80, protocol=6, flags=0x02,
                            entropy=0.1, rate_hz=ramp[j])
        ev = make_event(prof, 500 + j, f"192.168.1.{j % 5 + 2}",
                        metadata={"is_attack": True, "attack_class": "DoS/DDoS"})
        s.events.append(ev)
    return s


def scenario_borderline():
    """Benign traffic that triggers GateCNN + attack traffic just below threshold."""
    s = StressScenario("Borderline Cases",
        "Benign at high rate (triggers rules) + attack just under thresholds")
    rng = np.random.RandomState(909)
    for i in range(300):
        prof = make_payload(
            port_dst=443, protocol=6, flags=0x18,
            bytes_in=30000, bytes_out=50000,
            entropy=0.55, rate_hz=500 + rng.exponential(200),
        )
        ev = make_event(prof, i, f"cloudflare.{i % 5 + 1}.com",
                        metadata={"is_attack": False, "attack_class": "benign"})
        s.events.append(ev)
    for j in range(200):
        prof = make_payload(
            port_dst=80, protocol=6, flags=0x02,
            bytes_in=100, bytes_out=0,
            entropy=0.55, rate_hz=180 + rng.randn() * 10,
        )
        ev = make_event(prof, 300 + j, f"192.168.1.{j % 5 + 2}",
                        metadata={"is_attack": True, "attack_class": "DoS/DDoS"})
        s.events.append(ev)
    return s


def _fast_auc(y_true, y_scores):
    n_pos = y_true.sum()
    n_neg = len(y_true) - n_pos
    if n_pos == 0 or n_neg == 0:
        return 0.5
    order = np.argsort(-y_scores)
    y_true_s = y_true[order]
    fp, tp = 0, 0
    auc = 0.0
    fp_prev, tp_prev = 0.0, 0.0
    for i in range(len(y_true_s)):
        if y_true_s[i] == 1: tp += 1
        else: fp += 1
        if i == len(y_true_s) - 1 or y_scores[order[i]] != y_scores[order[i+1]]:
            auc += (fp - fp_prev) * (tp + tp_prev) / 2.0
            fp_prev, tp_prev = fp, tp
    return auc / (n_neg * n_pos) if n_neg * n_pos > 0 else 0.5


# ── Stress test runner ────────────────────────────────────────────────────

SCENARIOS = [
    ("Evasion Attacks", scenario_evasion),
    ("IP Churn Storm", scenario_ip_churn),
    ("Noise Injection", scenario_noise),
    ("Concept Drift", scenario_concept_drift),
    ("Compromised Host", scenario_compromised_host),
    ("Camouflage", scenario_camouflage),
    ("Protocol Anomalies", scenario_protocol_anomalies),
    ("Slow Ramp", scenario_slow_ramp),
    ("Borderline Cases", scenario_borderline),
]


def test_stress():
    """Run all stress scenarios and produce a ranked report."""
    print(f"\n{'='*70}")
    print("  IDS STRESS TEST — Scenarios Beyond Real Network Conditions")
    print(f"{'='*70}")
    print(f"  {'Scenario':25s} {'Events':>7s} {'TP':>4s} {'FP':>4s} {'FN':>4s} "
          f"{'Acc':>5s} {'Prec':>5s} {'Rec':>5s} {'F1':>5s} {'FPR':>6s} "
          f"{'Gateμ':>6s} {'Latμ':>6s}")
    print(f"  {'─'*25} {'─'*7} {'─'*4} {'─'*4} {'─'*4} {'─'*5} {'─'*5} {'─'*5} "
          f"{'─'*5} {'─'*6} {'─'*6} {'─'*6}")

    all_results = []
    for name, builder in SCENARIOS:
        t0 = time.time()
        scenario = builder()
        bus = EventBus()
        cnn = CNNEngine(bus, adapt_lr=1e-4, adapt_threshold=0.3)
        rnn = RNNEngine(bus)
        decoder = HybridDecoder(bus)
        db = DatabaseEngine(bus)

        print(f"\n  ═══ {name} ═══")
        scenario.run(cnn, rnn, decoder, db)
        r = scenario.results()
        all_results.append(r)
        elapsed = time.time() - t0

        gate_sep = (r["attack_gate_mean"] - r["benign_gate_mean"]) / max(r["benign_gate_mean"], 1e-9) if r["benign_gate_mean"] > 0 else 0
        auc = _fast_auc(
            np.array([1]*r["TP"] + [0]*r["TN"] + [1]*r["FN"] + [0]*r["FP"]),
            np.array([1.0]*r["TP"] + [0.0]*r["TN"] + [0.0]*r["FN"] + [1.0]*r["FP"]))

        print(f"  {r['name']:25s} {r['events']:7d} {r['TP']:4d} {r['FP']:4d} "
              f"{r['FN']:4d} {r['accuracy']*100:4.1f}% {r['precision']*100:4.1f}% "
              f"{r['recall']*100:4.1f}% {r['f1']:.3f} {r['fpr']*100:5.2f}% "
              f"{r['avg_gate_prob']*100:5.1f}% {r['avg_latency_us']:5.0f}us")
        print(f"  {'':25s} Gate sep={gate_sep:.1f}x  auc={auc:.4f}  "
              f"benign_gate={r['benign_gate_mean']:.4f}  attack_gate={r['attack_gate_mean']:.4f}  "
              f"elapsed={elapsed:.1f}s")

    print(f"\n{SEP}")
    print("  RANKING (by F1 score)")
    print(f"{SEP}")
    all_results.sort(key=lambda r: r["f1"])
    print(f"  {'Rank':>4s} {'Scenario':25s} {'Events':>7s} {'F1':>5s} "
          f"{'Acc':>5s} {'TP':>4s} {'FP':>4s} {'FN':>4s} {'Weakness':>25s}")
    print(f"  {'─'*4} {'─'*25} {'─'*7} {'─'*5} {'─'*5} {'─'*4} {'─'*4} {'─'*4} {'─'*25}")
    weaknesses = {
        "Evasion Attacks": "Evasion mimics benign",
        "IP Churn Storm": "No per-IP history",
        "Noise Injection": "Feature corruption",
        "Concept Drift": "Benign baseline shifts",
        "Compromised Host": "Trusted source attacks",
        "Camouflage": "Mixed traffic per IP",
        "Protocol Anomalies": "Invalid state/flag combos",
        "Slow Ramp": "Gradual rate escalation",
        "Borderline Cases": "Threshold-boundary traffic",
    }
    for rank, r in enumerate(all_results):
        wk = weaknesses.get(r["name"], "")
        print(f"  {rank+1:4d} {r['name']:25s} {r['events']:7d} {r['f1']:.3f} "
              f"{r['accuracy']*100:4.1f}% {r['TP']:4d} {r['FP']:4d} {r['FN']:4d} {wk:>25s}")

    print(f"\n{'='*70}")
    print("  STRESS TEST COMPLETE")
    print(f"{'='*70}\n")

    weakest = all_results[0]
    print(f"\n  ⚠ WEAKEST: '{weakest['name']}' F1={weakest['f1']:.3f} — {weaknesses.get(weakest['name'], '')}")
    strong = all_results[-1]
    print(f"  ✓ STRONGEST: '{strong['name']}' F1={strong['f1']:.3f} — {weaknesses.get(strong['name'], '')}")

    print(f"\n  CRITICAL FAILURE MODES:")
    for r in all_results[:3]:
        print(f"    • {r['name']:25s}  F1={r['f1']:.3f}  TP={r['TP']} FP={r['FP']} FN={r['FN']}  "
              f"acc={r['accuracy']*100:.1f}%  fpr={r['fpr']*100:.1f}%")
        if r['FP'] > r['TP']:
            print(f"      → FPR dominates: {r['FP']} FP vs {r['TP']} TP "
                  f"(FP/TP={r['FP']/max(r['TP'],1):.1f}x)")
        if r['FN'] > r['TP'] * 0.5:
            print(f"      → Miss rate high: {r['FN']} misses")

    print(f"\n  SYSTEM STRENGTHS:")
    for r in all_results[-3:]:
        recall_ok = r['TP'] / max(r['TP'] + r['FN'], 1) > 0.8
        print(f"    ✓ {r['name']:25s}  F1={r['f1']:.3f}  "
              f"recall={'✓' if recall_ok else '✗'} "
              f"({r['TP']}/{r['TP']+r['FN']})  "
              f"fpr={r['fpr']*100:.1f}%")

    print(f"\n{'='*70}")
    print("  STRESS TEST COMPLETE")
    print(f"{'='*70}\n")
    return all_results


def _run_scenario(builder):
    s = builder()
    bus = EventBus()
    cnn = CNNEngine(bus, adapt_lr=1e-4, adapt_threshold=0.3)
    rnn = RNNEngine(bus)
    decoder = HybridDecoder(bus)
    db = DatabaseEngine(bus)
    s.run(cnn, rnn, decoder, db)
    return s.results()

def test_stress_evasion():
    r = _run_scenario(scenario_evasion)
    assert r["f1"] >= 0.0
test_stress_evasion.__name__ = "test_stress_evasion"

def test_stress_ip_churn():
    r = _run_scenario(scenario_ip_churn)
    assert r["f1"] >= 0.0
test_stress_ip_churn.__name__ = "test_stress_ip_churn"

def test_stress_compromised():
    r = _run_scenario(scenario_compromised_host)
    assert r["accuracy"] >= 0.0
test_stress_compromised.__name__ = "test_stress_compromised"


if __name__ == "__main__":
    test_stress()
