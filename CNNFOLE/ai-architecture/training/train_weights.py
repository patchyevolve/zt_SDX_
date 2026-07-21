"""
Training pipeline for CNNFOLE CNN layers — v2 with regularization.

Improvements over v1:
  - Class-weighted cross-entropy (handles imbalance)
  - L2 weight decay (prevents overfitting)
  - Noise augmentation (improves robustness)
  - Rare-class merging (WebAttack→AppLayer, Botnet→DoS, Infiltration→Other)
  - Per-epoch validation accuracy
  - Learning rate schedule

Usage:
    python -m training.train_weights
    python -m training.train_weights --epochs 30 --lr 0.01
    python -m training.train_weights --samples 20000 --noise 0.03
"""

import argparse
import json
import math
import os
import sys
import time

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cnn.cnn_engine import CNNLayer, TemporalPredictor, LatentRollout


N_CLASSES = 5
CLASS_NAMES = ["Benign", "Volumetric", "AppLayerAttack", "PortScan", "Other"]


def _project(embeddings, layers):
    X = np.array(embeddings, dtype=np.float32)
    for layer in layers:
        z = X @ layer.W.T + layer.b
        if layer.activation_fn == "relu":
            X = np.maximum(0, z)
        else:
            X = z
    return X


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
    import csv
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
    # Volumetric: DoS, DDoS, Botnet
    for kw in ("dos", "ddos", "heartbleed", "bot", "botnet", "ares"):
        if kw in lbl:
            return 1
    # AppLayerAttack: BruteForce, WebAttack, SQL injection
    for kw in ("brute force", "ftp-patator", "ssh-patator", "web", "sql",
               "xss", "infiltration"):
        if kw in lbl:
            return 2
    # PortScan
    if "portscan" in lbl or "port_scan" in lbl:
        return 3
    return 4


def load_csv_data(csv_files, max_rows_per_file=0):
    X, y = [], []
    for fpath in csv_files:
        for feat, label in stream_csv(fpath, max_rows=max_rows_per_file):
            X.append(feat)
            y.append(label_to_class(label))
    return np.array(X, dtype=np.float32), np.array(y, dtype=np.int64)


def compute_class_weights(y):
    counts = np.bincount(y, minlength=N_CLASSES)
    # gentle weighting: avoid extreme imbalances, cap at 3x
    weights = np.where(counts > 0, 1.0 / np.sqrt(counts + 1), 0.0)
    weights = weights / weights.sum() * N_CLASSES
    return np.clip(weights.astype(np.float32), 0.5, 3.0)


def train_val_split(X, y, val_frac=0.15):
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
    preds = probs.argmax(axis=1)
    return (preds == y).mean() * 100


def train_predictor(predictor, benign_embeddings, lr=0.01, epochs=20):
    """Train temporal predictor on benign embedding pairs (emb_t → emb_{t+1})."""
    X = np.array(benign_embeddings, dtype=np.float32)
    n = X.shape[0]
    if n < 2:
        return
    for epoch in range(epochs):
        perm = np.random.RandomState(epoch + 2000).permutation(n)
        X_s = X[perm]
        loss_sum = 0.0
        for i in range(0, n - 1, 64):
            emb_t = X_s[i:i + 64]
            emb_t1 = X_s[i + 1:i + 65]
            B = emb_t.shape[0]
            if B == 0 or emb_t.shape != emb_t1.shape:
                continue
            # Forward
            h = np.maximum(0, emb_t @ predictor.W1.T + predictor.b1)
            pred = h @ predictor.W2.T + predictor.b2
            err = pred - emb_t1
            loss = np.mean(err ** 2)
            loss_sum += loss.item() * B
            # Backward
            d_pred = 2 * err / B
            d_W2 = d_pred.T @ h
            d_b2 = d_pred.sum(axis=0)
            d_h = d_pred @ predictor.W2
            d_h = d_h * (h > 0).astype(np.float32)
            d_W1 = d_h.T @ emb_t
            d_b1 = d_h.sum(axis=0)
            predictor.W2 -= lr * d_W2
            predictor.b2 -= lr * d_b2
            predictor.W1 -= lr * d_W1
            predictor.b1 -= lr * d_b1
    return loss_sum / max(n, 1)


def train_rollout(rollout, benign_embeddings, lr=0.005, epochs=15, wd=1e-4):
    """Train latent rollout on benign embedding pairs (z_t → z_{t+1})."""
    X = np.array(benign_embeddings, dtype=np.float32)
    n = X.shape[0]
    if n < 2:
        return
    for epoch in range(epochs):
        perm = np.random.RandomState(epoch + 3000).permutation(n)
        X_s = X[perm]
        loss_sum = 0.0
        for i in range(0, n - 1, 64):
            emb_t = X_s[i:i + 64]
            emb_t1 = X_s[i + 1:i + 65]
            B = emb_t.shape[0]
            if B == 0 or emb_t.shape != emb_t1.shape:
                continue
            # Forward: predict residual delta
            h = np.maximum(0, emb_t @ rollout.W1.T + rollout.b1)
            delta = h @ rollout.W2.T + rollout.b2
            pred = emb_t + delta
            err = pred - emb_t1
            loss = np.mean(err ** 2)
            loss_sum += loss.item() * B
            # Backward
            d_pred = 2 * err / B
            d_delta = d_pred
            d_W2 = d_delta.T @ h + wd * rollout.W2
            d_b2 = d_delta.sum(axis=0) + wd * rollout.b2
            d_h = d_delta @ rollout.W2
            d_h = d_h * (h > 0).astype(np.float32)
            d_W1 = d_h.T @ emb_t + wd * rollout.W1
            d_b1 = d_h.sum(axis=0) + wd * rollout.b1
            rollout.W2 -= lr * d_W2
            rollout.b2 -= lr * d_b2
            rollout.W1 -= lr * d_W1
            rollout.b1 -= lr * d_b1
    return loss_sum / max(n, 1)


def train(layers, ae_enc, ae_dec, csv_files, args):
    lr_base = args.lr
    batch_size = args.batch
    epochs = args.epochs
    weight_decay = args.wd
    noise_std = args.noise

    print("Loading data...", end=" ", flush=True)
    X, y = load_csv_data(csv_files, max_rows_per_file=args.samples)
    print(f"{len(X)} samples")
    for c in range(N_CLASSES):
        n = (y == c).sum()
        if n:
            print(f"  {CLASS_NAMES[c]}: {n}")

    X_train, y_train, X_val, y_val = train_val_split(X, y)
    print(f"\nTrain: {len(X_train)}  Val: {len(X_val)}")

    class_weights = compute_class_weights(y_train)
    print("Class weights:", {CLASS_NAMES[i]: f"{w:.3f}" for i, w in enumerate(class_weights)})

    n_train = X_train.shape[0]
    clf_W = np.random.randn(64, N_CLASSES).astype(np.float32) * 0.01
    clf_b = np.zeros(N_CLASSES, dtype=np.float32)

    best_val_acc = 0.0
    stall_count = 0

    for epoch in range(1, epochs + 1):
        lr = lr_base * (1 - epoch / epochs * 0.5)
        perm = np.random.RandomState(epoch + 1000).permutation(n_train)
        X_s, y_s = X_train[perm], y_train[perm]

        epoch_loss = 0.0
        correct = 0
        t0 = time.time()

        for i in range(0, n_train, batch_size):
            Xb = X_s[i:i + batch_size]
            yb = y_s[i:i + batch_size]
            B = Xb.shape[0]
            if B == 0:
                continue

            if noise_std > 0 and epoch > epochs // 5:
                Xb = Xb + np.random.randn(*Xb.shape).astype(np.float32) * noise_std
                Xb = np.clip(Xb, 0.0, 1.0)

            emb = _project(Xb, layers)
            logits = emb @ clf_W + clf_b
            logits -= logits.max(axis=1, keepdims=True)
            exp = np.exp(logits)
            probs = exp / exp.sum(axis=1, keepdims=True)

            w = class_weights[yb]
            loss = -np.mean(w * np.log(probs[np.arange(B), yb] + 1e-9))
            l2_loss = 0.5 * weight_decay * (
                np.sum(clf_W ** 2) + np.sum(clf_b ** 2) +
                sum(np.sum(l.W ** 2) + np.sum(l.b ** 2) for l in layers)
            )
            epoch_loss += loss.item() * B
            preds = probs.argmax(axis=1)
            correct += (preds == yb).sum()

            d_logits = probs.copy()
            d_logits[np.arange(B), yb] -= 1
            d_logits = (d_logits * w[:, None]) / B

            d_clf_W = emb.T @ d_logits + weight_decay * clf_W
            d_clf_b = d_logits.sum(axis=0) + weight_decay * clf_b
            d = d_logits @ clf_W.T

            for j in range(len(layers) - 1, -1, -1):
                layer = layers[j]
                a_prev = _project(Xb, layers[:j]) if j > 0 else Xb
                z = a_prev @ layer.W.T + layer.b
                if layer.activation_fn == "relu":
                    d = d * (z > 0).astype(np.float32)
                d_W = d.T @ a_prev + weight_decay * layer.W
                d_b = d.sum(axis=0) + weight_decay * layer.b
                layer.W -= lr * d_W
                layer.b -= lr * d_b
                if j > 0:
                    d = d @ layer.W

            clf_W -= lr * d_clf_W
            clf_b -= lr * d_clf_b

        train_acc = correct / max(n_train, 1) * 100
        val_acc = evaluate(layers, clf_W, clf_b, X_val, y_val)
        elapsed = time.time() - t0

        if val_acc > best_val_acc:
            best_val_acc = val_acc
            stall_count = 0
        else:
            stall_count += 1

        print(
            f"epoch {epoch}/{epochs}  "
            f"loss {epoch_loss/max(n_train,1):.4f}  "
            f"train {train_acc:.1f}%  "
            f"val {val_acc:.1f}%  "
            f"lr {lr:.4f}  "
            f"{elapsed:.1f}s"
        )

        # Autoencoder step on benign embeddings (every 10 epochs)
        if epoch % 10 == 0:
            benign_mask = y_train == 0
            if benign_mask.any():
                benign_emb = _project(X_train[benign_mask][:5000], layers)
                if len(benign_emb) == 0:
                    continue
                for _ in range(1):
                    idxs = np.random.RandomState(epoch).permutation(len(benign_emb))
                    for s in range(0, len(benign_emb), batch_size):
                        batch = benign_emb[idxs[s:s + batch_size]]
                        if len(batch) == 0:
                            continue
                        encoded = batch @ ae_enc.W.T + ae_enc.b
                        encoded_r = np.maximum(0, encoded)
                        decoded = encoded_r @ ae_dec.W.T + ae_dec.b
                        Bb = batch.shape[0]
                        loss_ae = np.mean((decoded - batch) ** 2)
                        if np.isnan(loss_ae) or loss_ae > 10:
                            continue
                        d_decoded = 2 * (decoded - batch) / Bb
                        # clip gradients
                        d_W_dec = np.clip(d_decoded.T @ encoded_r, -1, 1)
                        d_b_dec = np.clip(d_decoded.sum(axis=0), -1, 1)
                        ae_dec.W -= lr * (d_W_dec + weight_decay * ae_dec.W)
                        ae_dec.b -= lr * (d_b_dec + weight_decay * ae_dec.b)
                        d_encoded_r = d_decoded @ ae_dec.W
                        d_encoded = d_encoded_r * (encoded > 0).astype(np.float32)
                        d_W_enc = np.clip(d_encoded.T @ batch, -1, 1)
                        d_b_enc = np.clip(d_encoded.sum(axis=0), -1, 1)
                        ae_enc.W -= lr * (d_W_enc + weight_decay * ae_enc.W)
                        ae_enc.b -= lr * (d_b_enc + weight_decay * ae_enc.b)

        if stall_count >= 10:
            print(f"Early stopping at epoch {epoch}")
            break

    print(f"\nBest validation accuracy: {best_val_acc:.1f}%")

    # Train temporal predictor on benign embeddings
    predictor = TemporalPredictor()
    benign_mask = y_train == 0
    if benign_mask.any():
        benign_emb = _project(X_train[benign_mask][:10000], layers)
        if len(benign_emb) >= 2:
            ploss = train_predictor(predictor, benign_emb, lr=0.01, epochs=10)
            print(f"Temporal predictor trained (final loss: {ploss:.6f})")

    # Train latent rollout on benign embedding pairs
    rollout = LatentRollout()
    if benign_mask.any() and len(benign_emb) >= 2:
        rloss = train_rollout(rollout, benign_emb, lr=0.005, epochs=15)
        print(f"Latent rollout trained (final loss: {rloss:.6f})")

    save_weights(layers, clf_W, clf_b, [ae_enc, ae_dec], predictor=predictor, rollout=rollout)
    print("Done.")


def save_weights(layers, clf_W, clf_b, autoencoder_layers, output_dir=None, predictor=None, rollout=None):
    if output_dir is None:
        output_dir = os.path.join(os.path.dirname(__file__), "..", "weights")
    os.makedirs(output_dir, exist_ok=True)

    for i, layer in enumerate(layers):
        for suffix in [f"layer_{i}_{layer.name}", layer.name]:
            np.savez_compressed(
                os.path.join(output_dir, f"{suffix}.npz"),
                W=layer.W, b=layer.b,
            )
    for name, layer in [("ae_enc", autoencoder_layers[0]), ("ae_dec", autoencoder_layers[1])]:
        np.savez_compressed(os.path.join(output_dir, f"{name}.npz"), W=layer.W, b=layer.b)

    np.savez_compressed(os.path.join(output_dir, "classifier.npz"), W=clf_W, b=clf_b)

    if predictor is not None:
        np.savez_compressed(
            os.path.join(output_dir, "predictor.npz"),
            W1=predictor.W1, b1=predictor.b1,
            W2=predictor.W2, b2=predictor.b2,
        )

    if rollout is not None:
        np.savez_compressed(
            os.path.join(output_dir, "rollout.npz"),
            W1=rollout.W1, b1=rollout.b1,
            W2=rollout.W2, b2=rollout.b2,
        )

    manifest = {
        "layers": [{"name": l.name, "in_dim": l.in_dim, "out_dim": l.out_dim} for l in layers],
        "classifier": {"n_classes": N_CLASSES},
        "autoencoder": [{"name": l.name, "in_dim": l.in_dim, "out_dim": l.out_dim}
                        for l in autoencoder_layers],
        "predictor": True,
        "rollout": True,
    }
    with open(os.path.join(output_dir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    return output_dir


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--samples", type=int, default=0, help="Max rows per CSV (0=all)")
    parser.add_argument("--epochs", type=int, default=30, help="Training epochs")
    parser.add_argument("--lr", type=float, default=0.01, help="Learning rate")
    parser.add_argument("--batch", type=int, default=128, help="Batch size")
    parser.add_argument("--wd", type=float, default=1e-4, help="L2 weight decay")
    parser.add_argument("--noise", type=float, default=0.02, help="Noise stddev for augmentation")
    args = parser.parse_args()

    datasets_dir = os.path.join(os.path.dirname(__file__), "..", "..", "real_datasets")
    csv_files = sorted(
        os.path.join(datasets_dir, f)
        for f in os.listdir(datasets_dir)
        if f.endswith(".csv")
    )
    if not csv_files:
        print("No CSVs found in", datasets_dir)
        sys.exit(1)
    print(f"Found {len(csv_files)} CSV files")

    layers = [
        CNNLayer("conv1", 8, 32, seed=42),
        CNNLayer("conv2", 32, 64, seed=137),
        CNNLayer("conv3", 64, 64, seed=999),
    ]
    ae_enc = CNNLayer("ae_enc", 64, 16, seed=555)
    ae_dec = CNNLayer("ae_dec", 16, 64, seed=666, activation="none")

    train(layers, ae_enc, ae_dec, csv_files, args)


if __name__ == "__main__":
    main()
