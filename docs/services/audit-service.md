# Audit Service: Forensic Integrity & Compliance Report

## 1. Overview
The **Audit Service** provides the source of truth for all security-relevant activities within the ZT-SDX ecosystem. In a high-assurance environment, logs must not only be comprehensive but also **immutable** and **verifiable**. The Audit Service ensures that every decision made by the system can be traced back to its origin and that the record of that decision cannot be altered or deleted.

## 2. Technical Implementation: The Immutable Log Chain
ZT-SDX implements a simplified **Block-Chaining** mechanism to ensure the integrity of the audit trail. This transforms the audit log from a simple table into a cryptographically linked list.

### 2.1 The Hashing Algorithm
Each log entry is hashed using **SHA-256**. The hash is calculated over the following fields:
- `prev_hash`: The cryptographic hash of the immediately preceding log entry.
- `actor`: The identity performing the action (User ID or Service Name).
- `action`: The specific operation (e.g., `LOGIN`, `FILE_UPLOAD`, `POLICY_EVALUATE`).
- `resource`: The target of the action (File ID, Resource Path, etc.).
- `ip`: The source IP address of the request.
- `result`: The outcome of the action (`SUCCESS`, `FAILURE`, `BLOCK`).

### 2.2 Integrity Verification
The service provides a `/audit/verify` endpoint that recomputes the entire chain from the "Genesis" entry to the most recent entry.
- **Detection**: If any field in a historical log entry is changed, the recomputed hash will not match the stored hash.
- **Propagation**: Because each hash depends on the `prev_hash`, a single change at the beginning of the chain invalidates all subsequent entries.
- **Forensics**: This allows security teams to mathematically prove the integrity of the logs during a forensic investigation.

## 3. Data Architecture
### 3.1 Schema Design
The `audit_logs` table is optimized for high-speed, append-only operations:
- **`timestamp`**: UTC timestamp of the event.
- **`metadata`**: A JSONB column for service-specific context (e.g., risk scores, IDS reasoning).
- **`hash` & `prev_hash`**: The cryptographic links.
- **`org_id`**: For multi-tenant isolation and per-tenant audit exports.

### 3.2 Storage Optimization
To handle the high volume of events in a large-scale network:
- **Partitioning**: Logs can be partitioned by `org_id` or `timestamp` to ensure query performance remains stable.
- **Archiving**: Older logs are periodically hashed into a "Summary Block" and moved to cold storage (MinIO), with the summary hash remaining in the active chain.

## 4. Compliance & Regulatory Alignment
The Audit Service is designed to meet the stringent requirements of modern regulations:
- **GDPR (Article 30)**: Maintains a detailed record of processing activities.
- **SOC2 (Common Criteria 7.2)**: Provides the necessary evidence for system monitoring and anomaly detection.
- **HIPAA (Administrative Safeguards)**: Ensures that access to Protected Health Information (PHI) is tracked and auditable.

## 5. Security Methodology: "Logging as a Defense"
In ZT-SDX, logging is not a passive activity. It is an active part of the defense-in-depth strategy:
1. **Asynchronous Recording**: Services send audit events via a background task to ensure zero impact on user latency.
2. **Alert Triggering**: The Audit Service can trigger the **Alert Service** if it detects a sequence of failed integrity checks.
3. **Forensic Search**: Advanced filtering allows for the reconstruction of an attacker's "kill chain" across multiple services.

## 6. Future Enhancements
- **Distributed Ledger Integration**: Exporting periodic "Checkpoints" to a public or private blockchain for third-party verification.
- **Real-time Integrity Monitoring**: A background worker that continuously verifies the chain and alerts on any discrepancy.
- **Automatic Log Redaction**: Using NLP to identify and mask PII that might have been inadvertently included in metadata fields before the log is hashed.
