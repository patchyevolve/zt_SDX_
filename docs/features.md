# ZT-SDX: Current Capabilities & Implementation

## 1. Identity & Access Management

### Multi-Tenant Governance
- **Tenant Isolation**: Logical isolation of data, users, and organizations at the database and storage layers.
- **Hierarchical Structuring**: Organizations, Departments, and Roles for enterprise modeling.

### Authentication
- **Argon2id Hashing**: Password protection using Argon2id.
- **Contextual MFA**: Time-based OTP (TOTP) with step-up triggers based on real-time risk score.
- **Device Fingerprinting**: Hardware tracking and trust scoring for credential theft detection.

### User Lifecycle
- **Secure Provisioning**: Admin-initiated onboarding with one-time activation codes.
- **Instant Revocation**: Global session termination and account suspension.

## 2. Zero Trust Defense

### Risk Scoring Engine
- **Hybrid approach**: 14 deterministic security rules (60% weight) + IsolationForest statistical anomaly detection (40% weight).
- **Feature tracking**: 8-dimensional feature vector per user (login frequency, geographic distance, download velocity, device trust, etc.).
- **Risk-embedded tokens**: Live risk scores injected into JWT payloads for stateless policy enforcement downstream.

### Intrusion Detection (CNNFOLE)
- **Deterministic signatures**: Regex-based SQLi, XSS, path traversal, command injection detection.
- **CNN-based traffic analysis**: Convolutional layers extract spatial features from request metadata and packet headers.
- **Temporal sequence analysis**: Recurrent networks and state-space models detect patterns across time windows.
- **Hierarchical correlation**: Multi-timescale monitoring (1s to 10min) to identify coordinated campaigns.
- **Real-time response**: CRITICAL detections trigger automatic BLOCK at the Gateway.

### Policy Enforcement
- **PDP/PEP architecture**: Policy Decision Point (policy-service) separated from Policy Enforcement Point (gateway-api).
- **Risk-adaptive policies**: Access decisions factor in the user's current risk score, clearance level, and device trust.
- **Default deny**: All access must be explicitly granted by a matching policy rule.

## 3. Data Security

### Encryption
- **AES-256-GCM**: Per-file authenticated encryption.
- **Key hierarchy**: Unique 32-byte DEK per file, wrapped with a system-level KEK.
- **Chunked mode**: Files >= 4MB split into independently encrypted chunks for streaming.
- **Integrity verification**: SHA-256 hash computed at upload and verified at download.

### Secure Sharing
- **Cryptographic links**: Random 32-byte tokens, SHA-256 stored, with configurable expiry and download limits.
- **Instant revocation**: Share links can be deleted; subsequent download requests return 404.

### Background Scanning
- **DLP inspection**: Asynchronous content scanning for PAN, Aadhaar, SSN, API keys, passwords, and code secrets.
- **Risk-scored disposition**: File status set to ACTIVE or QUARANTINED based on combined DLP + risk assessment.

## 4. Audit & Compliance

### Immutable Audit Trail
- **Hash chaining**: Each entry stores `SHA256(prev_hash || actor || action || resource || ip || result)`.
- **Integrity verification**: Endpoint recomputes the chain and reports the first broken link.

### Alert Management
- **Severity-graded alerts**: All security signals (IDS, risk threshold breach, DLP match) collected in a unified view.
- **Full context**: Each alert includes type, severity, score delta, actor, and description.

### Frontend Dashboard
- **Role-gated navigation**: SUPER_ADMIN, SECURITY_ADMIN, AUDITOR roles have access to admin panels.
- **Live views**: Risk profiles, audit chain with pagination, alert list with severity filters, file browser with upload/download/share.

## 5. Infrastructure

- **Containerized microservices**: Docker Compose orchestration with 10 service containers.
- **Async processing**: Redis task queue for background DLP scanning with at-least-once delivery semantics.
- **Stateless design**: All services (except worker) are horizontally scalable behind the Gateway.
- **Internal network isolation**: Only Gateway, Frontend, Postgres, Redis, and MinIO expose ports externally.
