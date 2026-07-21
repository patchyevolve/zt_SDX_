# Risk Service: Adaptive Security Scoring

## 1. Overview
The **Risk Service** computes real-time risk scores (0–100) for every identity in the system based on their behavior. These scores drive adaptive security decisions: MFA step-up at moderate risk, action denial at high risk, and account lock at critical risk.

## 2. Scoring Architecture

The risk score is a weighted composite of two independent evaluation stages:

```
final_score = rule_score × 0.6 + anomaly_score × 0.4
```

### 2.1 Rule Engine (60% weight)

14 deterministic rules scored additively, capped at 100:

| Category | Rule | Threshold | Points |
|----------|------|-----------|--------|
| Auth | new_device | new_device == 1 | +20 |
| Auth | failed_logins_light | 3–4 failed_logins_1h | +15 |
| Auth | failed_logins_medium | 5–9 failed_logins_1h | +25 |
| Auth | failed_logins_heavy | 10+ failed_logins_1h | +40 |
| Auth | geo_distance_far | >= 1000 km | +20 |
| Auth | impossible_travel | >= 5000 km | +35 |
| Device | low_trust_device | device_trust < 60 | +10 |
| Device | very_low_trust_device | device_trust < 30 | +20 |
| File | file_activity | rapid_download_count >= 1 | +5 |
| File | rapid_download_light | 5–9 rapid_download_count | +15 |
| File | rapid_download_heavy | 10+ rapid_download_count | +35 |
| File | secret_file_access | 1–2 secret_file_accesses | +10 |
| File | secret_file_access_high | 3+ secret_file_accesses | +25 |
| Policy | policy_deny | 1–2 denied_attempts | +15 |
| Policy | policy_deny_repeated | 3+ denied_attempts | +30 |

Rules are evaluated sequentially. Multiple rules can fire for the same event. Each fired rule is recorded in the response for explainability.

### 2.2 Statistical Anomaly Detection (40% weight)

An IsolationForest model is trained on 8-dimensional feature vectors:

| Feature | Description |
|---------|-------------|
| failed_logins_1h | Login failures in the last hour |
| failed_logins_24h | Login failures in the last 24 hours |
| new_device | Binary flag: first-seen device |
| geo_distance_km | Distance from last known location |
| rapid_download_count | File operations in current window |
| secret_file_accesses | Access count for SECRET files |
| denied_attempts | Policy denial count |
| device_trust | 0–100 score from fingerprint data |

The model learns the distribution of normal behavior from historical data. Samples deviating from the learned distribution receive higher anomaly scores, normalized to 0–100.

### 2.3 Score Mapping

| Range | Level | Recommended Action |
|-------|-------|--------------------|
| 0–20 | LOW | ALLOW |
| 21–45 | MEDIUM | LOG |
| 46–70 | HIGH | MFA_REQUIRED |
| 71–100 | CRITICAL | DENY |

## 3. Feature Pipeline

### Event Processing
When a telemetry event arrives via `POST /risk/score`:

1. **Load current state**: Feature vector loaded from Redis (hot cache) or PostgreSQL (cold store)
2. **Apply event**: Counters incremented based on event type (login failures, file operations, policy denials, device trust modifiers for VPN/TOR/VM/rooted/new fingerprint)
3. **Persist counters**: Increments applied atomically via Redis HINCRBY with TTL
4. **Score**: Vector passed through rule engine + anomaly detector
5. **Store**: Event recorded in `risk_events` table, risk profile upserted in `risk_profiles` table, feature snapshot saved to `risk_features` table
6. **Sync**: Updated risk score pushed to auth-service's user record

### Feature Store
Two-layer storage:
- **Redis**: Current state and counters with 1-hour TTL (`features:{user_id}`, `features:{user_id}:counters`)
- **PostgreSQL**: Historical snapshots in `risk_features` table for model training

## 4. Model Training

### Training Pipeline
- **Trigger**: Manual (`POST /risk/train`) or automatic (background task every 5 minutes)
- **Minimum samples**: 100 feature vectors required before training starts
- **Algorithm**: `sklearn.ensemble.IsolationForest(n_estimators=100, contamination=0.05)`
- **Output**: Pickled model uploaded to MinIO with versioned key (`models/isolation_forest_v{N}.pkl`)
- **Hot-reload**: Model loaded into the live scorer without service restart

### Versioning
- Each training run increments a version counter (Redis `ml:model_version`)
- On startup, the latest version is loaded from MinIO
- Version tracking enables rollback and audit of which model generated each score

## 5. Integration Points

| Consumer | How It Uses Risk Scores |
|----------|------------------------|
| gateway-api | Fetches risk score via `POST /risk/score` on upload/download; embeds in JWT during login |
| auth-service | Receives synced score via `PATCH /auth/users/{id}/risk-score`; stored in User.risk_score column |
| worker-service | Sends `FILE_UPLOAD` events; uses returned score + DLP result for file disposition |
| alert-service | Receives alerts when risk thresholds are breached (anomaly detector) |
| frontend | Displays risk profiles in admin dashboard (Accounts tab + Risk Center tab) |
