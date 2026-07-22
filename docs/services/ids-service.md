# IDS Service: CNNFOLE Intrusion Detection

## 1. Overview
The **IDS Service** provides real-time request inspection using the **CNNFOLE** (Convolutional Neural Network for Online Log Evaluation) engine. Every HTTP request routed through the Gateway is inspected for malicious content before reaching the target service.

## 2. Detection Pipeline

### 2.1 Deterministic Signatures
The first pass checks request metadata (method, path, headers, payload size) against five regex-based signatures:

- **SQL injection**: Pattern matching on query parameters and request body
- **Cross-site scripting**: Script tag and event handler detection
- **Path traversal**: `../` and encoded variants in URL paths
- **Command injection**: Shell metacharacters and system command patterns
- **Sensitive file access**: Attempts to read `/etc/passwd`, `.env`, configuration files, etc.

Any signature match produces an immediate BLOCK decision. The service also maintains TRUSTED_IPS and TRUSTED_NETWORKS lists; requests from trusted sources with low rate (< 5 req/s) are automatically downgraded from CRITICAL/HIGH to MEDIUM to prevent false positives.

### 2.2 CNNFOLE Traffic Analysis
If no deterministic signature matches, the request is passed to the CNNFOLE engine for behavioral analysis. The engine is the `ThreatIntelligenceEngine` from `CNNFOLE/ai-architecture/threat_intelligence/threat_intelligence_engine.py`, loaded at startup with lazy initialization of the full neural pipeline (CNN + RNN + Hybrid Decoder + Database).

#### Layer 0 — Spatial Feature Extraction (CNN)
Convolutional layers process request features extracted from each request (source IP, method, path, user agent, payload size, timing). Key components:

- **Feature projection**: Raw request metadata mapped to a 64-dimensional embedding via three convolutional layers with batch normalization
- **Gate classifier**: Binary scoring layer that estimates the probability of malicious intent
- **Online benign centroid**: A running Mahalanobis distance tracker computes `latent_score` as how far the current embedding is from the benign distribution centroid, providing an anomaly signal orthogonal to the Gate CNN
- **Blend formula**: `is_attack_prob = min(1.0, heuristic * (1.0 + 0.6 * latent))` — zero heuristic ⇒ zero output, preventing concept drift FPs
- **Attack classifier**: 6-class classifier trained to identify specific attack types (DoS, brute force, port scan, web attack, lateral movement, C2)
- **Reconstruction check**: Autoencoder computes reconstruction error; high error indicates traffic deviating from observed baselines

#### Layer 1 — Temporal Sequence Analysis (RNN/SSM)
Recurrent and state-space layers track request sequences per source IP over time. The engine maintains a 32-dimensional state vector per IP, updated with each request. This enables detection of:

- Slow brute force attempts spread across minutes
- Distributed scanning from multiple endpoints
- Periodic C2 beaconing at regular intervals
- Gradual data exfiltration below per-request thresholds

#### Layer 2 — Hierarchical Correlation
A two-level hierarchy correlates events across four timescales (1s, 10s, 60s, 600s):

- **Per-IP tracking**: Fast timescales detect burst attacks (DoS, rapid scanning)
- **Global state**: Slow timescales detect coordinated multi-host campaigns
- **Promotion logic**: Sustained anomalous activity at lower tiers is promoted to higher tiers for cross-entity correlation

### 2.3 Decision Fusion
Outputs from all three layers are fused through an attention-weighted decoder that produces:

- **Threat level**: CRITICAL, HIGH, MEDIUM, LOW, or INFO
- **Confidence score**: 0.0–1.0
- **Prediction**: Specific attack type or anomaly description

### 2.4 Neural Pipeline Decision Override
The IDS service reads `nn_decision` from the threat intelligence result and applies a direct override when the neural pipeline is confident but the rule-based threat level is low:

| nn_decision | threat_level | Override |
|-------------|-------------|----------|
| Block/Escalate | INFO/LOW | decision → BLOCK, threat_level → CRITICAL |
| Alert | INFO/LOW | decision → ALERT, threat_level → HIGH |

This ensures the CNNFOLE pipeline's decisions are respected at runtime, not just the MITRE/baseline/campaign scores.

### 2.5 Decision Mapping

| Engine Output | Gateway Action |
|---------------|----------------|
| CRITICAL | BLOCK — 403 Forbidden, alert created |
| HIGH | ALERT — request allowed, high-priority alert fired |
| MEDIUM | LOG — request allowed, event logged |
| LOW | LOG — request allowed, event logged |
| INFO | ALLOW — pass through |

## 3. Performance

- **Inference timeout**: 500ms per request; the engine returns ALLOW with a logged warning if exceeded
- **Fail-open**: If the IDS service is unreachable, traffic passes through with a logged warning
- **Trusted IP bypass**: Internal networks and configured trusted IPs skip certain checks
- **Per-IP rate tracking**: 60-second sliding window tracks request frequency per source IP

## 4. Integration

The IDS service is called by the Gateway's IDS Shield middleware on every request. The middleware:

1. Extracts request metadata (method, path, query params, headers, payload size, source IP)
2. Sends metadata to the IDS service via `POST /ids/inspect`
3. Maps the returned threat level to a Gateway decision
4. Logs the inspection result to the audit service
5. Returns 403 if BLOCK, otherwise passes the request to the next middleware

## 5. Threat Intelligence Endpoints

| Endpoint | Purpose |
|----------|---------|
| `GET /ids/threats` | Current active threats and indicators from the engine |
| `GET /ids/stats` | Detection statistics: block/alert/allow counts per threat level |

## 6. Architecture

The IDS service is a single FastAPI application (`main.py`) with no internal subpackage structure. The CNNFOLE engine codebase lives at `/CNNFOLE/ai-architecture/` and is copied into the Docker image at build time. The engine is loaded at startup; if loading fails, the service runs in pass-through mode with deterministic signatures only.

## 7. Stress Test Validation

The CNNFOLE pipeline is validated against 9 stress test scenarios (`tests/test_stress.py`):

| Scenario               | Events | F1    | FPR    | Notes                                  |
|------------------------|--------|-------|--------|----------------------------------------|
| Concept Drift          | 2000   | 0.843 | 0.0%   | Benign baseline shifts                 |
| Slow Ramp              | 1000   | 0.889 | 0.0%   | Gradual escalation                     |
| Compromised Host       | 750    | 0.800 | 0.0%   | Trusted source attacks                 |
| Camouflage             | 1000   | 0.634 | 0.0%   | Mixed traffic per IP                   |
| Protocol Anomalies     | 800    | 0.611 | 0.0%   | Invalid state/flag combos              |
| IP Churn Storm         | 2000   | 0.673 | 10.4%  | No per-IP history                      |
| Noise Injection        | 800    | 0.582 | 11.3%  | Feature corruption                     |
| Evasion Attacks        | 500    | 0.368 | 2.8%   | Evasion mimics benign                  |
| Borderline Cases       | 500    | 0.000 | 100.0% | Threshold-boundary (sensor limitation) |

5 of 9 scenarios achieve 0% FPR. Run with: `pytest tests/test_stress.py -v`

## 8. Key Fixes

| Fix | File | Description |
|-----|------|-------------|
| CNN blend formula | `cnn/cnn_engine.py:384` | Multiplicative blend eliminates concept drift FPs |
| Decision cooldown | `decoder/decoder_engine.py:284` | Early return for Ignore/Log prevents cascade |
| Decision labels | `decoder/decoder_engine.py:487` | Fixed Monitor/Alert/Block scale |
| gate_or_latent | `decoder/decoder_engine.py:471` | Local score override for borderline cases |
| TIE pipeline | `threat_intelligence/threat_intelligence_engine.py` | Neural pipeline integration with lazy init |
| _UNSET sentinel | `decoder/decoder_engine.py:357` | Prevents TIE→decoder→TIE recursion |
