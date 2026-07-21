# ZT-SDX: Zero Trust Secure Data Exchange — Technical Architecture

## 1. Overview

The Zero Trust Secure Data Exchange (ZT-SDX) is a secure document exchange platform built on Zero Trust principles. Every request is independently verified regardless of its origin, every file is encrypted before storage, every security-relevant action is recorded in a tamper-evident audit chain, and access decisions are evaluated in real time against the requesting user's role, clearance level, current risk score, and device posture.

The system is composed of nine microservices coordinated by a Gateway API that acts as the sole external entry point.

## 2. System Architecture

```
                    ┌─────────────────────────────────────┐
                    │          Web Frontend                │
                    │   React 18 SPA (Vite dev :5173)      │
                    │   Proxy: /api/* -> gateway:8000      │
                    └──────────────────┬──────────────────┘
                                       │
                    ┌──────────────────▼──────────────────┐
                    │         GATEWAY API (:8000)          │
                    │  IDS Shield → Rate Limit → JWT Auth  │
                    │         → RBAC → Route               │
                    └──┬───┬───┬───┬───┬───┬───┬───┬──────┘
                       │   │   │   │   │   │   │   │
         ┌─────────────┘   │   │   │   │   │   │   └────────────┐
         ▼                 ▼   ▼   ▼   ▼   ▼   ▼                ▼
   ┌──────────┐   ┌──────────┐ ┌───┐ ┌───┐ ┌───┐ ┌───┐  ┌──────────┐
   │ IDS Svc │   │ Auth Svc │ │...│ │...│ │...│ │...│  │ Worker   │
   └────┬─────┘   └────┬─────┘ └───┘ └───┘ └───┘ └───┘  └──────────┘
        │              │       │     │     │     │
   ┌────▼────┐    ┌────▼────┐  │  ┌──▼──┐  │  ┌──▼──┐
   │ CNNFOLE │    │PostgreSQL│  │  │Redis│  │  │MinIO│
   │  Engine │    │          │  │  │     │  │  │     │
   └─────────┘    └─────────┘  │  └─────┘  │  └─────┘
                               │           │
                    ┌──────────▼───────────▼──────┐
                    │  Policy   Risk              │
                    │  Alert    Audit             │
                    │  File                       │
                    └─────────────────────────────┘
```

## 3. Service Descriptions

### 3.1 Gateway API
The single entry point for all external traffic. Implements a middleware pipeline:
1. **IDS Shield**: Calls the ids-service to inspect each request for malicious payloads
2. **Rate Limiter**: Sliding-window Redis-backed limits per endpoint/IP (e.g., 30 req/min on login)
3. **JWT Validation**: Verifies token signature, expiry, and org_id isolation
4. **RBAC Evaluation**: Calls policy-service to verify `f(role, resource, action, clearance, risk, device)`
5. **Routing**: Proxies authorized requests to internal services via async httpx client

### 3.2 Auth Service
Complete identity lifecycle management:
- Registration (bootstrap SUPER_ADMIN only) and employee provisioning with activation codes
- Login with Argon2id password verification, device fingerprint registration, and risk-scored session creation
- 6-digit TOTP-based MFA with Redis-backed expiry
- JWT issuance (15-minute access token, 8-hour refresh token with rotation)
- Session revocation on logout

### 3.3 Policy Service
Stateless RBAC evaluator. Default policies define 6 roles with clearance levels and risk tolerances:
- SUPER_ADMIN: access up to TOP_SECRET, risk threshold 90
- SECURITY_ADMIN: access up to SECRET, risk threshold 80
- DEPT_HEAD: access up to CONFIDENTIAL, risk threshold 60
- MANAGER: access up to INTERNAL, risk threshold 50
- EMPLOYEE: access up to INTERNAL, risk threshold 40
- AUDITOR: read-only, access up to INTERNAL, risk threshold 60

### 3.4 File Service
Encrypted file storage and sharing:
- Per-file AES-256-GCM encryption with unique 32-byte Data Encryption Keys
- Key hierarchy: each DEK is wrapped with a system-level Key Encryption Key
- Chunked encryption (4MB blocks) for files >= 4MB enabling streaming downloads
- SHA-256 plaintext integrity verification at upload and download
- Cryptographic share links: random 32-byte token, SHA-256 stored, configurable expiry and download limits

### 3.5 Audit Service
Immutable event logging:
- Each entry stores `hash = SHA256(prev_hash || actor || action || resource || ip || result)`
- Chain integrity verification endpoint recomputes the entire chain and reports broken links
- Org-scoped query isolation prevents cross-tenant data leakage

### 3.6 Alert Service
Security alert storage. Alerts are created by the risk-service (threshold breaches) and the gateway (IDS detections) with severity levels LOW through CRITICAL. Each alert carries a score delta and a human-readable description.

### 3.7 Risk Service
Real-time behavioral risk scoring:
- **Rule engine (60% weight)**: 14 deterministic rules covering authentication anomalies, device trust, file access patterns, and policy violations
- **Statistical anomaly detection (40% weight)**: IsolationForest trained on 8-dimensional feature vectors (login frequency, geographic distance, download velocity, device trust, etc.)
- Composite score mapped to actions: 0–20 ALLOW, 21–45 LOG, 46–70 MFA_REQUIRED, 71–100 DENY
- Two-layer feature store: Redis (hot) + PostgreSQL (cold)
- Periodic model retraining (5-minute interval) with versioned artifacts in MinIO and hot-reload without restart

### 3.8 IDS Service
Real-time request inspection:
- **Deterministic signatures**: Regex-based detection of SQL injection, XSS, path traversal, and command injection
- **CNNFOLE engine**: Convolutional and recurrent neural network analysis of request features for anomalous pattern detection
- **Decision mapping**: CRITICAL → BLOCK, HIGH → ALERT, MEDIUM/LOW → LOG, INFO → ALLOW
- Per-IP sliding window rate tracking (60s window)
- Fail-open: if the engine is unavailable, traffic passes with a logged warning

### 3.9 Worker Service
Async background processor consuming from a Redis queue:
- Downloads decrypted file content from file-service
- Runs DLP content inspection (PAN, Aadhaar, SSN, API keys, passwords, code secrets)
- Sends telemetry to risk-service for scoring
- Updates file disposition to ACTIVE or QUARANTINED based on combined DLP + risk result
- Claims pending jobs from crashed workers on startup (at-least-once semantics)

## 4. Data Flow: File Upload

```
1. Client POST /api/upload (multipart)
   └─ Gateway middleware:
      ├─ IDS Shield → ids-service (BLOCK if malicious)
      ├─ Rate Limiter → Redis (throttle if exceeded)
      ├─ JWT Auth → verify token
      └─ RBAC → policy-service (DENY if unauthorized)
2. Gateway calls file-service POST /files/upload
   ├─ Validate file type and size
   ├─ Generate random 32-byte DEK
   ├─ Encrypt with AES-256-GCM
   ├─ Store ciphertext in MinIO
   ├─ Store metadata + wrapped DEK in PostgreSQL
   └─ Return file metadata + file_id
3. Gateway enqueues {file_id, owner_id, sensitivity} to Redis
4. Gateway responds 201 to client
5. Worker picks up the job asynchronously:
   ├─ Fetch decrypted content from file-service
   ├─ Run DLP scanner
   ├─ Send telemetry to risk-service
   ├─ Update file risk_score and status via file-service PATCH
   └─ Create alert if QUARANTINED (DLP match or high risk)
```

## 5. Security Properties

| Property | Implementation |
|----------|---------------|
| Confidentiality at rest | AES-256-GCM per-file encryption, KEK-wrapped DEKs |
| Confidentiality in transit | TLS between services (internal Docker network) |
| Integrity | SHA-256 plaintext hash for files; SHA-256 hash chain for audit events |
| Authentication | Argon2id password hashing, JWT with short expiry, refresh token rotation |
| Authorization | RBAC with clearance levels, risk-based step-up, per-request policy evaluation |
| Non-repudiation | Hash-chained immutable audit log with integrity verification |
| Tenant isolation | org_id scoping across all data queries |
| DoS protection | Redis-backed per-endpoint rate limiting |
| Intrusion detection | Deterministic signatures + neural network traffic analysis |
| Data leak prevention | Content scanning for PII, secrets, and sensitive patterns |
