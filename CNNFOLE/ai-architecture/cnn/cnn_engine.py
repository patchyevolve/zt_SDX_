"""
CNN Engine — L0 LocalAnalyzer (ids_level0.hpp)
Produces 64-dim embedding + rolling z-score anomaly score,
burst metric, and entropy — matching LocalState exactly.
"""
import json
import math
import os
import random
import numpy as np
from datetime import datetime
from collections import deque, defaultdict
from typing import Optional

EMBEDDING_DIM = 64   # kEmbeddingDim
LOCAL_WINDOW  = 64   # kLocalWindow

NORM = {
    "bytes_in":  65535.0, "bytes_out": 65535.0,
    "port_src":  65535.0, "port_dst":  65535.0,
    "protocol":  255.0,   "flags":     255.0,
    "entropy":   1.0,     "rate_hz":   10000.0,
}

def _relu(x):    return max(0.0, x)
def _sigmoid(x): return 1.0 / (1.0 + math.exp(-max(-20, min(20, x))))


class CNNLayer:
    """1D conv projection with Xavier init — deterministic per seed."""
    def __init__(self, name, in_dim, out_dim, seed, activation="relu"):
        self.name, self.in_dim, self.out_dim = name, in_dim, out_dim
        self.activation_fn = activation
        rng   = random.Random(seed)
        scale = math.sqrt(2.0 / (in_dim + out_dim))
        self.W = np.array(
            [[rng.gauss(0, scale) for _ in range(in_dim)] for _ in range(out_dim)],
            dtype=np.float32,
        )
        self.b = np.array(
            [rng.gauss(0, 0.01) for _ in range(out_dim)],
            dtype=np.float32,
        )

    def forward(self, x):
        if not isinstance(x, (list, np.ndarray)):
            raise TypeError(f"{self.name}: expected list or ndarray, got {type(x).__name__}")
        if len(x) < self.in_dim:
            raise ValueError(f"{self.name}: input dim {len(x)} < expected {self.in_dim}")
        xv  = np.asarray(x[:self.in_dim], dtype=np.float32)
        out = self.W @ xv + self.b
        if self.activation_fn == "relu":
            out = np.maximum(0.0, out)
        elif self.activation_fn == "sigmoid":
            out = 1.0 / (1.0 + np.exp(-np.clip(out, -20, 20)))
        elif self.activation_fn == "softmax":
            e_x = np.exp(out - np.max(out))
            out = e_x / e_x.sum()
        activation = float(out.mean())
        return out.tolist(), round(activation, 4)

class GateCNN:
    def __init__(self, entropy_thresh=0.60, rate_thresh=0.20, payload_thresh=0.40,
                 combo_entropy=0.30, combo_rate=0.05, asym_thresh=0.30):
        self.entropy_thresh = entropy_thresh
        self.rate_thresh = rate_thresh
        self.payload_thresh = payload_thresh
        self.combo_entropy = combo_entropy
        self.combo_rate = combo_rate
        self.asym_thresh = asym_thresh
        self.layer1 = CNNLayer("gate_fc1", 64, 16, seed=111)
        self.layer2 = CNNLayer("gate_fc2", 16, 1, seed=222, activation="sigmoid")

    def forward(self, raw_features):
        if len(raw_features) < 8:
            return 0.0

        bytes_in = raw_features[0]
        bytes_out = raw_features[1]
        entropy = raw_features[6]
        rate_hz = raw_features[7]

        prob = 0.0

        if entropy > self.entropy_thresh:
            prob += 0.35
        if rate_hz > self.rate_thresh:
            prob += 0.35
        if bytes_in > self.payload_thresh or bytes_out > self.payload_thresh:
            prob += 0.25
        if entropy > self.combo_entropy and rate_hz > self.combo_rate:
            prob += 0.15
        if bytes_out > self.asym_thresh and bytes_in < 0.20:
            prob += 0.20

        return min(prob, 1.0)

class AttackCNN:
    def __init__(self):
        self.layer1 = CNNLayer("atk_fc1", 64, 32, seed=333)
        self.layer2 = CNNLayer("atk_fc2", 32, 6, seed=444, activation="softmax")
        self.classes = ["DoS/DDoS", "EncryptedC2/Exfiltration", "BruteForce/CredentialStuffing", 
                        "FileSystemAnomaly/Ransomware", "LateralMovement/Persistence", "PortScan"]
    def forward(self, emb):
        x, _ = self.layer1.forward(emb)
        out, _ = self.layer2.forward(x)
        idx = np.argmax(out)
        return self.classes[idx], out

class Autoencoder:
    def __init__(self):
        self.enc1 = CNNLayer("ae_enc", 64, 16, seed=555)
        self.dec1 = CNNLayer("ae_dec", 16, 64, seed=666, activation="none")
    def forward(self, emb):
        encoded, _ = self.enc1.forward(emb)
        decoded, _ = self.dec1.forward(encoded)
        recon_error = np.mean((np.array(emb) - np.array(decoded)) ** 2)
        return float(recon_error)



class LocalAnalyzer:
    """
    Mirrors ids_level0.hpp LocalAnalyzer.
    Per-source rolling window → z-score anomaly, burst metric, entropy.
    """
    def __init__(self, window=LOCAL_WINDOW):
        self.window = window
        self._buf   = deque(maxlen=window)
        self._n     = 0
        self._mean  = [0.0, 0.0]
        self._var   = [1e-6, 1e-6]

    def process(self, payload: dict) -> dict:
        self._buf.append(payload)
        feat = [
            payload.get("bytes_in", 0) + payload.get("bytes_out", 0),
            payload.get("rate_hz", 0.0),
        ]
        self._n += 1
        lr = 0.02 if self._n >= 20 else 1.0 / max(self._n, 1)
        for i in range(2):
            delta = feat[i] - self._mean[i]
            self._mean[i] += lr * delta
            self._var[i]  = (1 - lr) * self._var[i] + lr * delta * delta

        anomaly_score = 0.0
        if self._n >= 4:
            for i in range(2):
                sigma = math.sqrt(max(self._var[i], 1e-6))
                z     = abs(feat[i] - self._mean[i]) / sigma
                anomaly_score = max(anomaly_score, z)
            entropy = payload.get("entropy", 0.0)
            burst   = self._burst_metric()
            anomaly_score += 0.5 if entropy > 0.85 else 0.0
            anomaly_score += 0.3 if burst   > 0.70 else 0.0
            anomaly_score  = min(anomaly_score / 5.0, 1.0)

        return {
            "anomaly_score": round(anomaly_score, 4),
            "entropy":       round(payload.get("entropy", 0.0), 4),
            "burst_metric":  round(self._burst_metric(), 4),
        }

    def _burst_metric(self) -> float:
        if len(self._buf) < 3:
            return 0.0
        rates = [p.get("rate_hz", 0.0) for p in self._buf]
        mean  = sum(rates) / len(rates)
        if mean < 1e-9:
            return 1.0
        var   = sum((r - mean) ** 2 for r in rates) / len(rates)
        return min(math.sqrt(var) / mean, 1.0)

    def reset(self):
        self._buf.clear()
        self._n = 0
        self._mean = [0.0, 0.0]
        self._var = [1e-6, 1e-6]


class TemporalPredictor:
    """
    2-layer MLP: 64 → 32 (ReLU) → 64.
    Predicts next embedding from current embedding.
    Prediction error = ||predicted - actual||^2 = anomaly signal.
    """
    def __init__(self, seed: int = 777):
        rng = random.Random(seed)
        self.W1 = np.array(
            [[rng.gauss(0, 0.1) for _ in range(64)] for _ in range(32)],
            dtype=np.float32,
        )
        self.b1 = np.zeros(32, dtype=np.float32)
        self.W2 = np.array(
            [[rng.gauss(0, 0.1) for _ in range(32)] for _ in range(64)],
            dtype=np.float32,
        )
        self.b2 = np.zeros(64, dtype=np.float32)

    def forward(self, emb: np.ndarray) -> np.ndarray:
        h = np.maximum(0, emb @ self.W1.T + self.b1)
        pred = h @ self.W2.T + self.b2
        return pred

    def pred_error(self, emb_t: np.ndarray, emb_t1: np.ndarray) -> float:
        pred = self.forward(emb_t)
        err = float(np.mean((pred - emb_t1) ** 2))
        return err


class LatentRollout:
    """
    Residual MLP: 64→64(ReLU)→64.
    Predicts delta from current embedding to next: z_{t+1} = z_t + delta(z_t).
    Enables multi-step "what-if" rollouts of benign latent trajectories.
    """
    def __init__(self, seed: int = 888):
        rng = random.Random(seed)
        scale = math.sqrt(2.0 / 64.0)
        self.W1 = np.array(
            [[rng.gauss(0, scale) for _ in range(64)] for _ in range(64)],
            dtype=np.float32,
        )
        self.b1 = np.zeros(64, dtype=np.float32)
        self.W2 = np.array(
            [[rng.gauss(0, scale) for _ in range(64)] for _ in range(64)],
            dtype=np.float32,
        )
        self.b2 = np.zeros(64, dtype=np.float32)

    def forward(self, emb: np.ndarray) -> np.ndarray:
        h = np.maximum(0, emb @ self.W1.T + self.b1)
        delta = h @ self.W2.T + self.b2
        return emb + delta

    def rollout_error(self, emb_t: np.ndarray, emb_t1: np.ndarray) -> float:
        pred = self.forward(emb_t)
        err = float(np.mean((pred - emb_t1) ** 2))
        return err

    def multi_step(self, emb_start: np.ndarray, steps: int) -> list:
        z = emb_start.copy()
        traj = [z.copy()]
        for _ in range(steps):
            h = np.maximum(0, z @ self.W1.T + self.b1)
            raw_delta = h @ self.W2.T + self.b2
            delta = np.tanh(raw_delta) * 0.1
            z = z + delta
            traj.append(z.copy())
        return traj


class CNNEngine:
    """
    L0 stage: per-source LocalAnalyzer + 3-layer CNN projection.
    Emits LocalState-equivalent: embedding(64), anomaly_score, entropy, burst_metric.
    """
    def __init__(self, event_bus, weights_dir: str = None,
                 adapt_lr: float = 1e-4, adapt_threshold: float = 0.3):
        self.event_bus = event_bus
        self.layers = [
            CNNLayer("conv1",  8, 32, seed=42),
            CNNLayer("conv2", 32, 64, seed=137),
            CNNLayer("conv3", 64, 64, seed=999),
        ]
        self._analyzers: dict = defaultdict(LocalAnalyzer)
        self.gate_cnn = GateCNN()
        self.attack_cnn = AttackCNN()
        self.autoencoder = Autoencoder()
        self.temporal_predictor = TemporalPredictor()
        self.rollout = LatentRollout()
        self._emb_history: dict = defaultdict(lambda: deque(maxlen=16))
        self._rollout_buffer: dict = defaultdict(lambda: deque(maxlen=8))
        self._trained = False
        self._adapt_lr = adapt_lr
        self._adapt_threshold = adapt_threshold
        self._adapt_count = 0
        self._benign_n = 0
        self._benign_centroid = np.zeros(64, dtype=np.float32)
        self._benign_var = np.ones(64, dtype=np.float32)
        self._behavioral_profiles: dict = {}
        self._behavioral_profile_buffer: dict = defaultdict(lambda: deque(maxlen=100))
        if weights_dir:
            self.load_weights(weights_dir)

    def load_weights(self, weights_dir: str):
        """Load trained weights from train_weights.py output directory."""
        manifest_path = os.path.join(weights_dir, "manifest.json")
        if not os.path.isfile(manifest_path):
            return
        with open(manifest_path) as f:
            manifest = json.load(f)
        for entry in manifest.get("layers", []):
            path = os.path.join(weights_dir, f"{entry['name']}.npz")
            alt = os.path.join(weights_dir, f"layer_{entry['name']}.npz")
            indexed = os.path.join(weights_dir, f"layer_0_{entry['name']}.npz")
            npz_path = path if os.path.isfile(path) else (alt if os.path.isfile(alt) else indexed)
            if os.path.isfile(npz_path):
                data = np.load(npz_path)
                for layer in self.layers:
                    if layer.name == entry["name"]:
                        layer.W = data["W"]
                        layer.b = data["b"]
        for entry in manifest.get("autoencoder", []):
            path = os.path.join(weights_dir, f"{entry['name']}.npz")
            if os.path.isfile(path):
                data = np.load(path)
                if entry["name"] == "ae_enc":
                    self.autoencoder.enc1.W = data["W"]
                    self.autoencoder.enc1.b = data["b"]
                elif entry["name"] == "ae_dec":
                    self.autoencoder.dec1.W = data["W"]
                    self.autoencoder.dec1.b = data["b"]
        pred_path = os.path.join(weights_dir, "predictor.npz")
        if os.path.isfile(pred_path):
            data = np.load(pred_path)
            self.temporal_predictor.W1 = data["W1"]
            self.temporal_predictor.b1 = data["b1"]
            self.temporal_predictor.W2 = data["W2"]
            self.temporal_predictor.b2 = data["b2"]
        rollout_path = os.path.join(weights_dir, "rollout.npz")
        if os.path.isfile(rollout_path):
            data = np.load(rollout_path)
            self.rollout.W1 = data["W1"]
            self.rollout.b1 = data["b1"]
            self.rollout.W2 = data["W2"]
            self.rollout.b2 = data["b2"]
        self._trained = True

    def _raw_features(self, payload: dict) -> list:
        return [
            payload.get("bytes_in",  0) / NORM["bytes_in"],
            payload.get("bytes_out", 0) / NORM["bytes_out"],
            payload.get("port_src",  0) / NORM["port_src"],
            payload.get("port_dst",  0) / NORM["port_dst"],
            payload.get("protocol",  0) / NORM["protocol"],
            payload.get("flags",     0) / NORM["flags"],
            min(payload.get("entropy",  0.0), 1.0),
            min(payload.get("rate_hz",  0.0) / NORM["rate_hz"], 1.0),
        ]

    def process_event(self, network_event: dict) -> dict:
        payload    = network_event.get("payload", {})
        frame_id   = network_event.get("frame_id", 0)
        source     = network_event.get("source", "")
        event_type = network_event.get("event_type", "NetworkPacket")

        # L0 rolling anomaly
        local = self._analyzers[source].process(payload)

        raw_features = self._raw_features(payload)
        x = raw_features
        last_activation = 0.0
        for layer in self.layers:
            x, last_activation = layer.forward(x)

        # New Pipeline: Gate -> Attack / Normal (AE)
        # ✓ FIX: Pass raw features to gate heuristic, not the 64-dim embedding
        heuristic_prob = self.gate_cnn.forward(raw_features)
        atk_class, atk_probs = "none", [0.0]*6

        recon_error = self.autoencoder.forward(x)

        x_arr = np.array(x, dtype=np.float32)
        if self._benign_n < 100:
            self._benign_n += 1
            delta = x_arr - self._benign_centroid
            self._benign_centroid += delta / self._benign_n
            self._benign_var += delta * (x_arr - self._benign_centroid)
        else:
            lr = 0.02
            delta = x_arr - self._benign_centroid
            self._benign_centroid += lr * delta
            self._benign_var = (1 - lr) * self._benign_var + lr * delta * delta

        if self._benign_n >= 10:
            var = np.maximum(self._benign_var, 1e-8)
            mahal = np.sqrt(np.sum((x_arr - self._benign_centroid) ** 2 / var))
            latent_score = 1.0 - float(np.exp(-mahal / 3.0))
        else:
            latent_score = 0.0

        is_attack_prob = min(1.0, heuristic_prob * (1.0 + 0.6 * latent_score))

        # Temporal prediction error
        history = self._emb_history[source]
        pred_error = 0.0
        if len(history) >= 1:
            prev_emb = np.array(history[-1], dtype=np.float32)
            pred_error = self.temporal_predictor.pred_error(prev_emb, x_arr)
        history.append(x)

        # Latent rollout error: how well does the rollout model predict the next step?
        rollout_buf = self._rollout_buffer[source]
        rollout_error = 0.0
        if len(rollout_buf) >= 1:
            prev_z = np.array(rollout_buf[-1], dtype=np.float32)
            rollout_error = self.rollout.rollout_error(prev_z, x_arr)
        rollout_buf.append(x)

        if is_attack_prob > 0.5:
            atk_class, atk_probs = self.attack_cnn.forward(x)

        anomaly_combined = min(1.0, 0.65 * is_attack_prob + 0.15 * recon_error + 0.10 * pred_error + 0.05 * rollout_error + 0.05 * local["anomaly_score"])

        # Per-source behavioral profiler
        buf = self._behavioral_profile_buffer[source]
        buf.append(anomaly_combined)
        if source not in self._behavioral_profiles:
            self._behavioral_profiles[source] = {"mean": 0.0, "std": 0.1, "count": 0}
        prof = self._behavioral_profiles[source]
        if len(buf) >= 10:
            arr = np.array(buf, dtype=np.float32)
            new_mean = float(np.mean(arr))
            new_std = max(float(np.std(arr)), 0.01)
            lr = 0.1
            prof["mean"] = (1 - lr) * prof["mean"] + lr * new_mean
            prof["std"] = (1 - lr) * prof["std"] + lr * new_std
        prof["count"] += 1
        if prof["std"] > 0:
            behavioral_anomaly = min(1.0, max(0.0, (anomaly_combined - prof["mean"]) / prof["std"]) * 0.15)
        else:
            behavioral_anomaly = 0.0
        anomaly_combined = min(1.0, anomaly_combined + behavioral_anomaly)

        feature_event = {
            "type":           "cnn_features",
            "frame_id":       frame_id,
            "source":         source,
            "event_type":     event_type,
            "feature_vector": [round(v, 6) for v in x],   # 64-dim embedding
            "is_attack_prob": float(is_attack_prob),
            "atk_class":      atk_class,
            "atk_probs":      atk_probs,
            "recon_error":    recon_error,
            "pred_error":     round(pred_error, 6),
            "rollout_error":  round(rollout_error, 6),
            "anomaly_combined": round(anomaly_combined, 4),
            "latent_anomaly_score": round(latent_score, 4),
            "behavioral_anomaly": round(behavioral_anomaly, 4),
            # LocalState fields
            "anomaly_score":  local["anomaly_score"],
            "entropy":        local["entropy"],
            "burst_metric":   local["burst_metric"],
            # raw payload fields for decoder
            "rate_hz":        payload.get("rate_hz",  0.0),
            "bytes_in":       payload.get("bytes_in", 0),
            "port_dst":       payload.get("port_dst", 0),
            "protocol":       payload.get("protocol", 0),
            "flags":          payload.get("flags",    0),
            "activation":     last_activation,
            "timestamp":      datetime.now().isoformat(),
        }

        # Online adaptation: slow SGD on low-anomaly frames
        if anomaly_combined < self._adapt_threshold and recon_error > 0:
            self._adapt(x, recon_error)

        self.event_bus.emit("cnn_features", feature_event)
        return feature_event

    def _adapt(self, embedding: list, recon_error: float):
        """One step of online SGD on autoencoder for benign frames."""
        lr = self._adapt_lr
        x = np.array(embedding, dtype=np.float32)
        # Forward through autoencoder
        enc = self.autoencoder.enc1.W @ x + self.autoencoder.enc1.b
        enc = np.maximum(0, enc)
        dec = self.autoencoder.dec1.W @ enc + self.autoencoder.dec1.b
        err = dec - x
        # Backward
        d_dec = 2 * err
        d_W_dec = np.outer(d_dec, enc)
        d_b_dec = d_dec
        d_enc = self.autoencoder.dec1.W.T @ d_dec
        d_enc = d_enc * (enc > 0).astype(np.float32)
        d_W_enc = np.outer(d_enc, x)
        d_b_enc = d_enc
        # Update with tiny lr
        self.autoencoder.dec1.W -= lr * d_W_dec
        self.autoencoder.dec1.b -= lr * d_b_dec
        self.autoencoder.enc1.W -= lr * d_W_enc
        self.autoencoder.enc1.b -= lr * d_b_enc
        self._adapt_count += 1

    def reset_source(self, source: str):
        self._emb_history.pop(source, None)

    def process_frame(self, frame_id: int) -> dict:
        """Synthetic shim."""
        fake = {
            "bytes_in":  random.randint(60, 1500),
            "bytes_out": random.randint(0, 500),
            "port_src":  random.randint(1024, 65535),
            "port_dst":  random.choice([80, 443, 22, 53, 8080]),
            "protocol":  random.choice([6, 17]),
            "flags":     random.choice([0x02, 0x18, 0x10]),
            "entropy":   round(random.uniform(0.1, 0.95), 4),
            "rate_hz":   round(random.uniform(10, 5000), 2),
        }
        return self.process_event({
            "payload":    fake,
            "frame_id":   frame_id,
            "source":     f"192.168.1.{random.randint(1, 50)}",
            "event_type": "NetworkPacket",
        })
