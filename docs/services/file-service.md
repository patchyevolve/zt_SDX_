# File Service: Secure Data Persistence & Lifecycle Report

## 1. Overview
The **File Service** is the custodian of all physical data within the ZT-SDX ecosystem. It provides a secure, abstraction layer over distributed object storage, ensuring that data is encrypted, categorized, and audited throughout its entire lifecycle—from ingress to archival or deletion.

## 2. Security Architecture: The "Safe-Deposit Box" Model
ZT-SDX treats every file as a sensitive asset. The File Service implements multiple layers of protection to prevent unauthorized access or data loss.

### 2.1 Server-Side Encryption (SSE)
Before any data is transmitted to the storage backend (**MinIO**), the File Service performs transparent, server-side encryption.
- **Algorithm**: AES-256-GCM (Galois/Counter Mode), providing both confidentiality and authenticity.
- **Key Management**: Keys are derived from a combination of system secrets and per-file salts, ensuring that even a partial compromise of the storage layer does not lead to data exposure.

### 2.2 Sensitivity-Based Access Control
Every file is tagged with a **Sensitivity Level**:
- **PUBLIC**: Shared data, available via public links.
- **INTERNAL**: Data restricted to the organization's authenticated users.
- **CONFIDENTIAL**: Restricted to specific departments or roles (e.g., HR, Executive).
- **SECRET**: The highest level, requiring high clearance and a low-risk user profile.

## 3. Storage Integration: MinIO S3
By using the S3 protocol via MinIO, the File Service achieves enterprise-grade storage capabilities:
- **Scalability**: Seamlessly handles millions of files and petabytes of data.
- **Durability**: Erasure coding and bit-rot protection ensure data integrity at the physical level.
- **Isolation**: Each organization in the multi-tenant system is mapped to isolated buckets or prefixes, preventing cross-tenant data leakage.

## 4. Asynchronous Security Pipeline
The File Service is the primary trigger for the **Worker Service**.
1. **Upload**: User streams a file to the File Service.
2. **Metadata**: Service records the file's owner, org, and sensitivity in **PostgreSQL**.
3. **Queueing**: A background task is pushed to **Redis** for deep security inspection.
4. **Quarantine**: New files are marked as `PENDING_SCAN` and are restricted from being shared or downloaded until cleared by the Worker Service.

## 5. Sharing & Governance
ZT-SDX provides granular control over how data leaves the "Safe-Deposit Box":
- **Internal Shares**: Granting access to other users within the organization.
- **External Shares**: Generating signed, time-limited URLs for external partners.
- **Expiration & Revocation**: All shares can have an `expires_at` timestamp. Revocation is instantaneous across the entire system by deleting the share record in PostgreSQL.

## 6. API Reference & Operations
- `POST /upload`: Handles multipart file uploads with on-the-fly encryption.
- `GET /download/{id}`: Streams decrypted content to the user, after passing the Gateway's security checks.
- `POST /share`: Generates access tokens for collaborative data exchange.
- `DELETE /{id}`: Performs a "Secure Delete" by removing both the database metadata and the physical storage object.

## 7. Future Roadmap
- **Client-Side Encryption (CSE)**: Allowing users to encrypt data locally before upload, ensuring that even the ZT-SDX administrators cannot view the content.
- **Automatic Classification**: Using NLP in the Worker Service to automatically suggest sensitivity levels based on file content.
- **Multi-Cloud Storage**: Distributing data across multiple providers (AWS, Azure, GCP) to enhance availability and prevent vendor lock-in.
