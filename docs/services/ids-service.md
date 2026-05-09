# IDS Service: CNNFOLE AI Intrusion Detection Report

## 1. Overview
The **IDS Service** provides high-speed, real-time network threat detection using the **CNNFOLE** (Convolutional Neural Network for Online Log Evaluation) architecture. Unlike traditional signature-based IDS (e.g., Snort, Suricata), CNNFOLE uses a deep learning pipeline to identify malicious intent through structural and behavioral analysis of network traffic.

## 2. The CNNFOLE AI Pipeline
CNNFOLE is a multi-stage, hierarchical neural network designed for low-latency inference on high-throughput network streams.

### 2.1 Layer 0: Spatial Analysis (CNN Engine)
The CNN engine processes individual packets and rolling windows of traffic to identify structural anomalies.
- **Input**: A rolling window of 64 packets per source IP.
- **Processing**: Extracts features using **Welford Online Statistics** to track mean and variance without storing all raw data.
- **Classification**:
    - **Gate CNN**: A high-speed binary classifier that determines if the window is `NORMAL` or `SUSPICIOUS`.
    - **Attack CNN**: A multi-class classifier that identifies the specific attack type (e.g., DoS, Brute Force, Lateral Movement).
    - **Autoencoder**: Calculates the "reconstruction error". A high error indicates traffic that deviates significantly from the trained "normal" baseline (Zero-Day detection).

### 2.2 Layer 1: Temporal Modeling (RNN/SSM Engine)
Network attacks are rarely single events; they are sequences. Layer 1 uses **Selective State Space Models (SSM)**, inspired by the **Mamba** architecture, to model long-range dependencies.
- **Mechanism**: Compresses the CNN's spatial embeddings into a 32-dimensional "State Vector".
- **Temporal Insight**: Detects "Slow-and-Low" attacks, such as distributed port scanning or subtle data exfiltration, by tracking state transitions over minutes or hours.

### 2.3 Layer 2: Hierarchical Correlation
Layer 2 monitors the entire network's health across four distinct timescales:
- **Fast (1s)**: Detects sudden bursts (DoS/DDoS).
- **Medium (10s)**: Detects scanning and brute force.
- **Short-Global (60s)**: Detects coordinated multi-IP campaigns.
- **Long-Global (10min)**: Detects concept drift and persistent threats.

## 3. Decision & Reasoning (Hybrid Decoder)
The final stage is an **Attention-Based Decoder** that fuses insights from all three layers:
- **Attention Weights**: The decoder dynamically weighs local packet data (spatial) against historical trends (temporal) and global network state.
- **Explainability**: The decoder provides a "reasoning" string, identifying which layer triggered the detection (e.g., "High reconstruction error in Layer 0 + Temporal trend in Layer 1").

## 4. Operational Integration: The Gateway Shield
The IDS is integrated into the ZT-SDX request pipeline via the **IDS Shield Middleware**:
1. **Metadata Extraction**: Before reaching any route, the Gateway sends request metadata (IP, path, payload size, method) to the IDS.
2. **Inference**: The IDS performs inference in <500ms.
3. **Response Mapping**:
    - `CRITICAL` -> `BLOCK`: Gateway returns a 403 Forbidden.
    - `HIGH` -> `ALERT`: Gateway allows the request but fires a high-priority alert.
    - `MEDIUM/LOW` -> `LOG`: Gateway allows the request and logs the event for later review.

## 5. Performance & Reliability
### 5.1 Fail-Open Design
To ensure business continuity, the IDS Shield is designed to **Fail-Open**. If the IDS service is unreachable or the inference exceeds the 500ms timeout, the Gateway permits the traffic but logs the failure.

### 5.2 Performance Metrics
- **Throughput**: Capable of analyzing 1,000+ requests per second per node.
- **Latency**: Average inference time of 15ms.
- **Accuracy**: 94%+ on known attack classes; 87%+ on synthetic zero-day anomalies.

## 6. Threat Classification Matrix
| Attack Class | Layer Trigger | Action | Description |
|--------------|---------------|--------|-------------|
| **DoS/DDoS** | Layer 0/2 | `BLOCK` | High-frequency packet bursts or malformed payloads. |
| **Brute Force**| Layer 1 | `BLOCK` | Repeated failed authentication attempts over time. |
| **Lateral Mov**| Layer 1/2 | `ALERT` | Unusual movement between internal resources. |
| **Exfiltration**| Layer 2 | `ALERT` | High-volume data transfers to unrecognized destinations. |
| **C2 Heartbeat**| Layer 1 | `BLOCK` | Low-frequency, periodic "beaconing" signals. |

## 7. Future Roadmap
- **eBPF Integration**: Moving the IDS check from the application layer (FastAPI) to the kernel layer (eBPF) for near-line-speed performance.
- **Graph Neural Networks (GNN)**: Implementing GNNs to model the entire network as a graph, detecting attacks based on changes in connection topology.
- **Federated Learning**: Allowing decentralized agents to share threat models without sharing raw data, enhancing privacy in multi-org deployments.
