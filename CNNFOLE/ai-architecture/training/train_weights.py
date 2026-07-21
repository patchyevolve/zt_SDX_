"""
Training pipeline for CNNFOLE CNN layers.

Loads CICIDS-2017 CSVs one at a time, streams in mini-batches,
shows per-epoch progress with accuracy/loss. Memory-efficient.

Usage:
    python -m training.train_weights
    python -m training.train_weights --epochs 10 --batch 64
"""

import argparse
import json
import math
import os
import sys
import time

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cnn.cnn_engine import CNNLayer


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
    if v == "" or v is None:
        return float(fallback)
    return float(v)


def stream_csv(filepath, max_rows=0):
    """Yield (features_8dim, label_str) one row at a time — O(1) memory per row."""
    import csv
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


def label_to_class(label):
    lbl = label.strip().lower()
    if lbl == "benign":
        return 0
    for kw, cls in [
        ("dos", 1), ("ddos", 1), ("heartbleed", 1),
        ("brute force", 2), ("ftp-patator", 2), ("ssh-patator", 2),
        ("web", 3), ("sql", 3), ("xss", 3),
        ("portscan", 4), ("port_scan", 4),
        ("bot", 5), ("botnet", 5), ("ares", 5),
        ("infiltration", 6),
    ]:
        if kw in lbl:
            return cls
    return 1


def build_batches(csv_files, batch_size, max_rows_per_file=0):
    """Generator: yields (feat_batch, class_batch) numpy arrays.
    One CSV at a time in memory — O(batch_size) RAM."""
    X_buf, y_buf = [], []
    for fpath in csv_files:
        for feat, label in stream_csv(fpath, max_rows=max_rows_per_file):
            X_buf.append(feat)
            y_buf.append(label_to_class(label))
            while len(X_buf) >= batch_size:
                yield (
                    np.array(X_buf[:batch_size], dtype=np.float32),
                    np.array(y_buf[:batch_size], dtype=np.int64),
                )
                X_buf = X_buf[batch_size:]
                y_buf = y_buf[batch_size:]
    if X_buf:
        yield np.array(X_buf, dtype=np.float32), np.array(y_buf, dtype=np.int64)


def count_samples(csv_files, max_rows_per_file=0):
    total = 0
    for fpath in csv_files:
        for _ in stream_csv(fpath, max_rows=max_rows_per_file):
            total += 1
    return total


def _fmt_time(secs):
    m, s = divmod(int(secs), 60)
    return f"{m}m{s}s"


def train(layers, ae_enc, ae_dec, csv_files, args):
    batch_size = args.batch
    epochs = args.epochs
    lr = args.lr

    print(f"Counting samples across {len(csv_files)} CSV files...", end=" ", flush=True)
    n_total = count_samples(csv_files, max_rows_per_file=args.samples)
    print(f"{n_total} total")

    n_classes = 7
    clf_W = np.random.randn(64, n_classes).astype(np.float32) * 0.01
    clf_b = np.zeros(n_classes, dtype=np.float32)

    for epoch in range(1, epochs + 1):
        t0 = time.time()
        epoch_loss = 0.0
        correct = 0
        n_seen = 0
        batch_count = 0

        for X, y in build_batches(csv_files, batch_size, max_rows_per_file=args.samples):
            B = X.shape[0]
            if B == 0:
                continue

            # Forward
            acts = [X]
            for layer in layers:
                z = acts[-1] @ layer.W.T + layer.b
                if layer.activation_fn == "relu":
                    a = np.maximum(0, z)
                else:
                    a = z
                acts.append(a)
            emb = acts[-1]

            logits = emb @ clf_W + clf_b
            logits -= logits.max(axis=1, keepdims=True)
            exp = np.exp(logits)
            probs = exp / exp.sum(axis=1, keepdims=True)
            loss = -np.mean(np.log(probs[np.arange(B), y] + 1e-9))
            epoch_loss += loss.item() * B
            preds = probs.argmax(axis=1)
            correct += (preds == y).sum()
            n_seen += B
            batch_count += 1

            # Backward
            d_logits = probs.copy()
            d_logits[np.arange(B), y] -= 1
            d_logits /= B

            d_clf_W = emb.T @ d_logits
            d_clf_b = d_logits.sum(axis=0)
            d = d_logits @ clf_W.T

            for j in range(len(layers) - 1, -1, -1):
                layer = layers[j]
                a_prev = acts[j]
                if layer.activation_fn == "relu":
                    d = d * (acts[j + 1] > 0).astype(np.float32)
                d_W = d.T @ a_prev
                d_b = d.sum(axis=0)
                layer.W -= lr * d_W
                layer.b -= lr * d_b
                if j > 0:
                    d = d @ layer.W

            clf_W -= lr * d_clf_W
            clf_b -= lr * d_clf_b

            # Progress line
            acc_sofar = correct / max(n_seen, 1) * 100
            avg_loss = epoch_loss / max(n_seen, 1)
            elapsed = _fmt_time(time.time() - t0)
            print(
                f"\repoch {epoch}/{epochs}  "
                f"batch {batch_count}  "
                f"loss {avg_loss:.4f}  "
                f"acc {acc_sofar:.1f}%  "
                f"samples {n_seen}/{n_total}  "
                f"elapsed {elapsed}  ",
                end="", flush=True,
            )

        acc = correct / max(n_seen, 1) * 100
        avg_loss = epoch_loss / max(n_seen, 1)
        elapsed = _fmt_time(time.time() - t0)
        print(f"\repoch {epoch}/{epochs}  loss {avg_loss:.4f}  acc {acc:.1f}%  samples {n_seen}  elapsed {elapsed}  ")

        # Autoencoder sub-training on benign embeddings (streaming)
        ae_loss_sum = 0.0
        ae_batches = 0
        for X, y in build_batches(csv_files, batch_size, max_rows_per_file=args.samples):
            benign_mask = y == 0
            if benign_mask.any():
                benign_X = X[benign_mask]
                emb = _project(benign_X, layers)
                for ae_epoch in range(1):
                    # Forward
                    encoded = emb @ ae_enc.W.T + ae_enc.b
                    encoded_r = np.maximum(0, encoded)
                    decoded = encoded_r @ ae_dec.W.T + ae_dec.b
                    loss_ae = np.mean((decoded - emb) ** 2)
                    ae_loss_sum += loss_ae.item() * emb.shape[0]
                    ae_batches += emb.shape[0]
                    # Backward
                    B_ae = emb.shape[0]
                    d_decoded = 2 * (decoded - emb) / B_ae
                    d_W_dec = d_decoded.T @ encoded_r
                    d_b_dec = d_decoded.sum(axis=0)
                    d_encoded_r = d_decoded @ ae_dec.W
                    d_encoded = d_encoded_r * (encoded > 0).astype(np.float32)
                    d_W_enc = d_encoded.T @ emb
                    d_b_enc = d_encoded.sum(axis=0)
                    ae_dec.W -= lr * d_W_dec
                    ae_dec.b -= lr * d_b_dec
                    ae_enc.W -= lr * d_W_enc
                    ae_enc.b -= lr * d_b_enc
        if ae_batches:
            print(f"         autoencoder loss {ae_loss_sum/max(ae_batches,1):.6f}")

    print(f"\nTraining complete in {_fmt_time(time.time() - t0)}")


def save_weights(layers, autoencoder_layers, output_dir: str = None):
    if output_dir is None:
        output_dir = os.path.join(os.path.dirname(__file__), "..", "weights")
    os.makedirs(output_dir, exist_ok=True)

    for i, layer in enumerate(layers):
        np.savez_compressed(
            os.path.join(output_dir, f"layer_{i}_{layer.name}.npz"),
            W=layer.W, b=layer.b,
        )
        np.savez_compressed(
            os.path.join(output_dir, f"{layer.name}.npz"),
            W=layer.W, b=layer.b,
        )
    for name, layer in [
        ("ae_enc", autoencoder_layers[0]),
        ("ae_dec", autoencoder_layers[1]),
    ]:
        np.savez_compressed(
            os.path.join(output_dir, f"{name}.npz"),
            W=layer.W, b=layer.b,
        )

    manifest = {
        "layers": [
            {"name": l.name, "in_dim": l.in_dim, "out_dim": l.out_dim}
            for l in layers
        ],
        "autoencoder": [
            {"name": l.name, "in_dim": l.in_dim, "out_dim": l.out_dim}
            for l in autoencoder_layers
        ],
    }
    with open(os.path.join(output_dir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    return output_dir


def main():
    parser = argparse.ArgumentParser(description="Train CNNFOLE weights on CICIDS-2017")
    parser.add_argument("--samples", type=int, default=0, help="Max rows per CSV (0=all)")
    parser.add_argument("--epochs", type=int, default=5, help="Training epochs")
    parser.add_argument("--lr", type=float, default=0.001, help="Learning rate")
    parser.add_argument("--batch", type=int, default=64, help="Batch size (controls RAM)")
    args = parser.parse_args()

    datasets_dir = os.path.join(os.path.dirname(__file__), "..", "..", "real_datasets")
    csv_files = sorted(
        os.path.join(datasets_dir, f)
        for f in os.listdir(datasets_dir)
        if f.endswith(".csv")
    )
    if not csv_files:
        print("No CSV files found in", datasets_dir)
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

    out_dir = save_weights(layers, [ae_enc, ae_dec])
    print(f"Weights saved to {out_dir}/")


if __name__ == "__main__":
    main()
