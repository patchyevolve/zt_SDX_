# Worker Service: Asynchronous Security & Maintenance Report

## 1. Overview
The **Worker Service** is the heavy-lifting engine of the ZT-SDX platform. It handles all resource-intensive and time-consuming tasks that would otherwise block the user-facing APIs. By operating asynchronously, the Worker Service ensures that the system remains responsive while still performing deep security analysis and periodic maintenance.

## 2. Architectural Design: The Task-Queue Pattern
The service operates on a **Distributed Task Queue** pattern using **Redis** as the message broker.
- **Producers**: The Gateway, File, and Risk services push tasks into specific Redis lists (`rpush`).
- **Consumers**: One or more Worker instances "listen" for tasks (`blpop`). This allows for horizontal scaling; as the volume of files increases, more Worker containers can be spun up to handle the load.
- **State Management**: Task progress and results are recorded in the central **PostgreSQL** database, allowing the user-facing services to poll for completion status.

## 3. Core Worker Modules
### 3.1 Security Scanner (Malware & DLP)
The primary responsibility of the worker is to "clear" new files for use.
- **Malware Analysis**: Uses a combination of signature-based scanning and heuristic behavioral analysis to detect malicious payloads.
- **Data Loss Prevention (DLP)**: Scans text-based files for PII (Personally Identifiable Information) such as Credit Card numbers, Social Security numbers, and API keys.
- **Quarantine Logic**: If a threat is detected, the worker:
    1. Updates the file status to `QUARANTINED`.
    2. Moves the file to an isolated storage bucket.
    3. Fires a high-priority alert to the **Alert Service**.
    4. Logs a detailed incident report in the **Audit Service**.

### 3.2 ML Model Trainer
The Worker Service coordinates the continuous learning of the **Risk Service**.
- **Data Aggregation**: Pulls historical `RiskEvent` and `AuditLog` data from PostgreSQL.
- **Training**: Runs Scikit-learn/PyTorch training scripts to update user behavioral baselines.
- **Deployment**: Serializes the new model and uploads it to **MinIO**, signaling the Risk Service to perform a "Hot Reload" of its inference engine.

### 3.3 Maintenance & Cleanup
Ensures the system remains clean and optimized:
- **Share Cleanup**: Deletes expired file shares and revokes associated access tokens.
- **Temp File Removal**: Cleans up artifacts generated during the scanning process.
- **Log Archiving**: Coordinates with the Audit Service to move older logs to cold storage.

## 4. Implementation Details
- **Engine**: Python with **Asyncio** for high-concurrency task processing.
- **Resilience**: Implements a "Retry with Exponential Backoff" for tasks that fail due to transient issues (e.g., a service being temporarily unreachable).
- **Isolation**: Each scan runs in a sandbox-like environment to prevent a malicious file from compromising the worker itself.

## 5. Future Enhancements
- **Dynamic Scaling**: Integration with Kubernetes Horizontal Pod Autoscaler (HPA) to scale workers based on Redis queue depth.
- **Advanced DLP**: Using Transformer-based models (e.g., BERT) for more accurate PII detection in unstructured text.
- **Sandbox Detonation**: Integrating with services like Cuckoo Sandbox to "run" suspicious files in a controlled environment and observe their behavior.

## 6. Performance Metrics
- **Average Scan Time**: <2s for files up to 10MB.
- **Queue Throughput**: Capable of processing 500+ tasks per minute per worker node.
- **Resource Efficiency**: Designed to maximize CPU utilization during scans while maintaining a low memory footprint for idle workers.
