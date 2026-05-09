# Risk Service: Adaptive Security Intelligence Report

## 1. Overview
The **Risk Service** is the analytical core of the ZT-SDX platform. It transforms raw security events into actionable intelligence by computing real-time risk scores for every identity in the system. This service is the "brain" that enables adaptive security, allowing the system to respond to threats at machine speed.

## 2. Theoretical Framework: Hybrid Risk Modeling
ZT-SDX employs a hybrid approach to risk scoring, combining **Deterministic Rules** with **Probabilistic Machine Learning**.

### 2.1 Deterministic Rule Engine (Heuristics)
The rule engine applies expert-defined security policies to specific events. This provides immediate protection against known attack patterns.
- **Additive Scoring**: Points are added for suspicious actions (e.g., `failed_logins`, `impossible_travel`).
- **Explainability**: Each point addition is linked to a specific rule ID, allowing for clear forensic explanations.
- **Low Latency**: Heuristic checks are extremely fast (<5ms), ensuring no impact on user experience.

### 2.2 Probabilistic ML Engine (Anomaly Detection)
The ML engine identifies "unknown unknowns" by learning the unique behavioral baseline of every user.
- **Algorithm**: Uses **Isolation Forests** and **Autoencoders** to detect statistical outliers in user behavior.
- **Feature Engineering**:
  - `time_of_day_anomaly`: Login at 3 AM for a 9-to-5 worker.
  - `frequency_anomaly`: 100 file downloads in 10 minutes (vs. a baseline of 5).
  - `resource_anomaly`: Accessing a `SECRET` server for the first time.
- **Learning**: The models are retrained periodically via the **Worker Service**, allowing the system to adapt to evolving user roles and business processes.

## 3. The Scoring Pipeline
The risk score (0-100) is calculated through a multi-stage pipeline:

1. **Event Ingestion**: Receives events from Gateway, Auth, and File services.
2. **Feature Extraction**: Aggregates events into time-windowed feature vectors (e.g., `last_1h_activity`).
3. **Parallel Scoring**:
   - **Rule Engine**: Calculates `Rule_Score`.
   - **ML Engine**: Calculates `ML_Anomaly_Score`.
4. **Weighted Fusion**:
   - `Final_Score = (W_rule * Rule_Score) + (W_ml * ML_Anomaly_Score)`
   - Default weights: `W_rule = 0.7`, `W_ml = 0.3`. This ensures that deterministic security rules take precedence while behavioral anomalies provide nuance.
5. **Decay Function**: Risk scores naturally decay over time (EMA - Exponential Moving Average) if no new suspicious events occur, allowing users to return to a "trusted" state.

## 4. Key Risk Indicators (KRIs)
| Category | Event Type | Risk Impact | Rationale |
|----------|------------|-------------|-----------|
| **Auth** | `LOGIN_FAILED` | +15-40 | Detects brute-force and credential stuffing. |
| **Auth** | `NEW_DEVICE` | +20 | Indicates potential account takeover. |
| **Geo**  | `IMP_TRAVEL` | +35 | Login from two distant locations in a short time. |
| **Data** | `BULK_DOWNLOAD`| +35 | Detects data exfiltration attempts. |
| **Access**| `POLICY_DENY` | +15-30 | Detects lateral movement and privilege probing. |

## 5. Implementation & Integration
- **PostgreSQL**: Stores the `RiskProfile` (current score) and `RiskEvent` (history) for auditability.
- **MinIO**: Acts as the Model Registry, storing serialized PyTorch/Scikit-learn models for consistent inference across service restarts.
- **Inter-Service Communication**:
  - **Gateway API**: Calls Risk Service for every sensitive action.
  - **Alert Service**: Receives notifications when a user hits a critical threshold (e.g., >80).
  - **Worker Service**: Triggers background training tasks.

## 6. Future Enhancements
- **Peer Group Analysis**: Comparing a user's behavior to their department's average to detect compromised accounts more accurately.
- **Graph-Based Correlation**: Linking disparate events across different users/IPs to identify coordinated multi-stage attacks.
- **Active Feedback Loop**: Allowing security analysts to "confirm" or "dismiss" alerts, providing labeled data for supervised ML model improvement.
