"""
Evaluate CNNFOLE classifier — v2 metrics + noise bench + threshold tuning.
"""
import argparse
import json
import os
import sys
import time

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cnn.cnn_engine import CNNLayer, GateCNN


N_CLASSES = 5
CLASS_NAMES = ["Benign", "Volumetric", "AppLayerAttack", "PortScan", "Other"]


def _col_val(row, key, fallback=0.0):
    v = row.get(key, fallback)
    return float(v) if v not in (None, "", b"") else float(fallback)


PROTO_MAP = {
    "tcp": 6, "udp": 17, "icmp": 1, "ip": 0,
    "igmp": 2, "ggp": 3, "ipv4": 4, "st": 5,
    "egp": 8, "igp": 9, "pup": 12, "hmp": 20,
    "xns-idp": 22, "rdp": 27, "iso-tp4": 29,
    "dccp": 33, "idpr-cmtp": 38, "ipv6": 41,
    "ipv6-route": 43, "ipv6-frag": 44, "idrp": 45,
    "rsvp": 46, "gre": 47, "esp": 50, "ah": 51,
    "skip": 57, "ipv6-icmp": 58, "ipv6-nonxt": 59,
    "ipv6-opts": 60, "vrrp": 112, "pgm": 113,
    "l2tp": 115, "sctp": 132, "fibre-channel": 133,
}


def stream_csv(filepath, max_rows=0):
    import csv, math
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader):
            if max_rows and i >= max_rows:
                break
            try:
                bytes_in = _col_val(row, "fwd_total_payload_bytes")
                bytes_out = _col_val(row, "bwd_total_payload_bytes")
                port_src = _col_val(row, "src_port")
                port_dst = _col_val(row, "dst_port")
                raw_proto = (row.get("protocol", "6") or "6").strip().lower()
                try:
                    protocol = float(raw_proto)
                except ValueError:
                    protocol = float(PROTO_MAP.get(raw_proto, 6))
                flags = 0
                if int(_col_val(row, "fin_flag_counts")): flags |= 0x01
                if int(_col_val(row, "syn_flag_counts")): flags |= 0x02
                if int(_col_val(row, "rst_flag_counts")): flags |= 0x04
                if int(_col_val(row, "psh_flag_counts")): flags |= 0x08
                if int(_col_val(row, "ack_flag_counts")): flags |= 0x10
                if int(_col_val(row, "urg_flag_counts")): flags |= 0x20
                iat_std = _col_val(row, "packet_IAT_std")
                entropy = min(1.0, math.log(1 + iat_std) / 10.0) if iat_std > 0 else 0.1
                rate = _col_val(row, "packets_rate")
                feat = [
                    min(bytes_in / 65535.0, 1.0),
                    min(bytes_out / 65535.0, 1.0),
                    min(port_src / 65535.0, 1.0),
                    min(port_dst / 65535.0, 1.0),
                    min(protocol / 255.0, 1.0),
                    min(flags / 255.0, 1.0),
                    entropy,
                    min(rate / 10000.0, 1.0),
                ]
                label = row.get("label", "Benign")
                yield feat, label
            except (ValueError, TypeError):
                continue


def label_to_class(lbl):
    lbl = lbl.strip().lower()
    if lbl == "benign":
        return 0
    for kw in ("dos", "ddos", "heartbleed", "bot", "botnet", "ares"):
        if kw in lbl:
            return 1
    for kw in ("brute force", "ftp-patator", "ssh-patator", "web", "sql",
               "xss", "infiltration"):
        if kw in lbl:
            return 2
    if "portscan" in lbl or "port_scan" in lbl:
        return 3
    return 4


def load_data(csv_files, max_rows_per_file=0):
    X, y = [], []
    for fpath in csv_files:
        for feat, label in stream_csv(fpath, max_rows=max_rows_per_file):
            X.append(feat)
            y.append(label_to_class(label))
    return np.array(X, dtype=np.float32), np.array(y, dtype=np.int64)


def _project(X, layers):
    for layer in layers:
        z = X @ layer.W.T + layer.b
        if layer.activation_fn == "relu":
            X = np.maximum(0, z)
        else:
            X = z
    return X


def train_val_split(X, y, val_frac=0.2):
    n = X.shape[0]
    perm = np.random.RandomState(42).permutation(n)
    n_val = int(n * val_frac)
    return X[perm[n_val:]], y[perm[n_val:]], X[perm[:n_val]], y[perm[:n_val]]


def evaluate(layers, clf_W, clf_b, X, y):
    emb = _project(X, layers)
    logits = emb @ clf_W + clf_b
    logits -= logits.max(axis=1, keepdims=True)
    exp = np.exp(logits)
    probs = exp / exp.sum(axis=1, keepdims=True)
    return probs, (probs.argmax(axis=1) == y).mean() * 100


def print_metrics(layers, clf_W, clf_b, X_val, y_val, tag="Validation"):
    probs, acc = evaluate(layers, clf_W, clf_b, X_val, y_val)
    preds = probs.argmax(axis=1)
    print(f"\n--- {tag} ---")
    print(f"Overall accuracy: {acc:.1f}%")
    cm = np.zeros((N_CLASSES, N_CLASSES), dtype=np.int64)
    for t, p in zip(y_val, preds):
        cm[t, p] += 1
    print(f"{'':>18}", end="")
    for c in CLASS_NAMES:
        print(f"{c:>14}", end="")
    print()
    for i in range(N_CLASSES):
        print(f"{CLASS_NAMES[i]:>18}", end="")
        for j in range(N_CLASSES):
            print(f"{cm[i,j]:>14}", end="")
        print()

    print(f"\n{'Class':>18} {'Prec':>9} {'Recall':>9} {'F1':>9} {'Support':>9}")
    for c in range(N_CLASSES):
        mask = y_val == c
        if mask.sum() == 0:
            continue
        tp = ((preds == c) & mask).sum()
        fp = ((preds == c) & ~mask).sum()
        fn = mask.sum() - tp
        prec = tp / max(tp + fp, 1)
        rec = tp / max(tp + fn, 1)
        f1 = 2 * prec * rec / max(prec + rec, 1e-9)
        print(f"{CLASS_NAMES[c]:>18} {prec:>8.1%} {rec:>8.1%} {f1:>8.3f} {int(mask.sum()):>9}")
    return cm, acc


def tune_gate_thresholds(layers, clf_W, clf_b, X_val, y_val):
    """Find optimal GateCNN thresholds to maximize F1 on validation."""
    print("\n--- GateCNN threshold tuning ---")
    emb = _project(X_val, layers)
    logits = emb @ clf_W + clf_b
    logits -= logits.max(axis=1, keepdims=True)
    exp = np.exp(logits)
    probs = exp / exp.sum(axis=1, keepdims=True)
    attack_prob = 1 - probs[:, 0]  # probability of any attack class

    best_f1, best_thresh = 0, 0.5
    for thresh in np.arange(0.1, 1.0, 0.05):
        pred_attack = attack_prob >= thresh
        true_attack = y_val != 0
        tp = (pred_attack & true_attack).sum()
        fp = (pred_attack & ~true_attack).sum()
        fn = (~pred_attack & true_attack).sum()
        prec = tp / max(tp + fp, 1)
        rec = tp / max(tp + fn, 1)
        f1 = 2 * prec * rec / max(prec + rec, 1e-9)
        if f1 > best_f1:
            best_f1 = f1
            best_thresh = thresh

    # Apply best threshold
    pred_attack = attack_prob >= best_thresh
    true_attack = y_val != 0
    tp = (pred_attack & true_attack).sum()
    fp = (pred_attack & ~true_attack).sum()
    fn = (~pred_attack & true_attack).sum()
    tn = (~pred_attack & ~true_attack).sum()
    print(f"Optimal threshold: {best_thresh:.2f}  (best F1={best_f1:.3f})")
    print(f"  TP={tp}  FP={fp}  FN={fn}  TN={tn}")
    print(f"  Precision={tp/max(tp+fp,1):.1%}  Recall={tp/max(tp+fn,1):.1%}")
    print(f"  TPR={tp/max(tp+fn,1):.1%}  FPR={fp/max(fp+tn,1):.1%}")
    return best_thresh


def noise_bench(layers, clf_W, clf_b, X_val, y_val):
    print("\n--- Noise robustness benchmark ---")
    for noise_lvl in [0.0, 0.02, 0.05, 0.1, 0.2, 0.5]:
        Xn = X_val + np.random.RandomState(0).randn(*X_val.shape).astype(np.float32) * noise_lvl
        Xn = np.clip(Xn, 0.0, 1.0)
        _, acc = evaluate(layers, clf_W, clf_b, Xn, y_val)
        drop = acc - 87.3  # baseline from v1
        print(f"  noise σ={noise_lvl:.2f}:  {acc:.1f}%  (Δ from v1: {drop:+.1f}pp)")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--samples", type=int, default=50000)
    args = parser.parse_args()

    datasets_dir = os.path.join(os.path.dirname(__file__), "..", "..", "real_datasets")
    csv_files = sorted(os.path.join(datasets_dir, f) for f in os.listdir(datasets_dir) if f.endswith(".csv"))
    print(f"Loading data ({args.samples} rows/file)...")
    X, y = load_data(csv_files, max_rows_per_file=args.samples)
    print(f"Total: {len(X)}")
    for c in range(N_CLASSES):
        n = (y == c).sum()
        if n:
            print(f"  {CLASS_NAMES[c]}: {n}")

    X_train, y_train, X_val, y_val = train_val_split(X, y)
    print(f"\nTrain: {len(X_train)}  Val: {len(X_val)}")

    layers = [
        CNNLayer("conv1", 8, 32, seed=42),
        CNNLayer("conv2", 32, 64, seed=137),
        CNNLayer("conv3", 64, 64, seed=999),
    ]

    # Load trained weights if available
    weights_dir = os.path.join(os.path.dirname(__file__), "..", "weights")
    manifest_path = os.path.join(weights_dir, "manifest.json")
    clf_W = np.random.randn(64, N_CLASSES).astype(np.float32) * 0.01
    clf_b = np.zeros(N_CLASSES, dtype=np.float32)

    if os.path.isfile(manifest_path):
        with open(manifest_path) as f:
            manifest = json.load(f)
        for entry in manifest.get("layers", []):
            for fname in [f"{entry['name']}.npz", f"layer_0_{entry['name']}.npz"]:
                p = os.path.join(weights_dir, fname)
                if os.path.isfile(p):
                    data = np.load(p)
                    for layer in layers:
                        if layer.name == entry["name"]:
                            layer.W = data["W"]
                            layer.b = data["b"]
        if os.path.isfile(os.path.join(weights_dir, "classifier.npz")):
            data = np.load(os.path.join(weights_dir, "classifier.npz"))
            clf_W = data["W"]
            clf_b = data["b"]
        print("Loaded trained weights from", weights_dir)
    else:
        print("No trained weights found — training from scratch")
        from training.train_weights import train as do_train
        do_train(layers, CNNLayer("ae_enc", 64, 16, seed=555),
                 CNNLayer("ae_dec", 16, 64, seed=666, activation="none"),
                 csv_files, type("args", (), {
                     "samples": args.samples, "epochs": 10, "lr": 0.01,
                     "batch": 128, "wd": 1e-4, "noise": 0.02
                 })())
        if os.path.isfile(os.path.join(weights_dir, "classifier.npz")):
            data = np.load(os.path.join(weights_dir, "classifier.npz"))
            clf_W = data["W"]
            clf_b = data["b"]

    # Evaluate
    print_metrics(layers, clf_W, clf_b, X_val, y_val)
    tune_gate_thresholds(layers, clf_W, clf_b, X_val, y_val)
    noise_bench(layers, clf_W, clf_b, X_val, y_val)

    # Final comparison
    print("\n--- Summary (v2 improvements) ---")
    print(f"Classes: 7 → {N_CLASSES} (merged rare types)")
    print(f"Regularization: L2={0.0001}, noise augmentation, class-weighted loss")
    print(f"Gate threshold: auto-tuned from validation data")


if __name__ == "__main__":
    main()
