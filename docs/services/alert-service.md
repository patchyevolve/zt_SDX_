# Alert Service: Incident Management & Response Report

## 1. Overview
The **Alert Service** is the centralized hub for incident awareness in the ZT-SDX platform. It aggregates security signals from across the entire microservices ecosystem, providing a unified view of the system's threat landscape. In a Zero Trust environment, the speed of incident detection and response is paramount, and the Alert Service is designed to minimize the "Time to Acknowledge" (TTA) and "Time to Resolve" (TTR).

## 2. Technical Implementation: Signal Aggregation
The service provides a standardized ingestion API (`/alerts/fire`) that is used by multiple system components:
- **IDS Service**: Fires alerts for detected network-level attacks (e.g., DoS, Brute Force).
- **Risk Service**: Fires alerts when a user's aggregate risk score crosses a critical threshold.
- **Worker Service**: Fires alerts when malware or sensitive PII (DLP) is detected during file scanning.
- **Gateway API**: Fires alerts for repeated rate-limit violations or unauthorized access attempts to critical resources.

## 3. Incident Classification & Severity
ZT-SDX uses a severity-based classification system to prioritize response efforts:

| Severity | Description | System Action | Response Requirement |
|----------|-------------|---------------|----------------------|
| **CRITICAL**| Active, high-impact threat (e.g., IDS Block, Malware). | Immediate automated block. | Instant notification; resolve < 1hr. |
| **HIGH**    | Significant risk spike or sensitive data leak. | Access restrictions applied. | Resolve < 4hrs. |
| **MEDIUM**  | Suspicious behavior (e.g., impossible travel). | Step-up MFA triggered. | Resolve < 24hrs. |
| **LOW**     | Minor anomalies or policy probing. | Logged for trend analysis. | Review weekly. |
| **INFO**    | System events (e.g., admin login). | Informational only. | No action required. |

## 4. Lifecycle Management
Every alert in ZT-SDX follows a structured lifecycle, ensuring accountability and a clear audit trail:
1. **OPEN**: The initial state when an alert is fired.
2. **IN_PROGRESS**: Assigned to a security analyst for investigation.
3. **RESOLVED**: The incident has been mitigated. A "Resolution Note" is required, documenting the findings and actions taken.
4. **DISMISSED**: The alert was determined to be a false positive.

## 5. Integration & Notifications
- **Audit Integration**: Every state change in an alert (Assign, Resolve, Dismiss) is automatically logged in the **Audit Service**.
- **Notification Engine**: (Planned) Extensible adapters for sending notifications to external systems like Slack, PagerDuty, or Email.
- **Risk Feedback**: Resolving an alert as "False Positive" can signal the **Risk Service** to adjust the user's score downwards.

## 6. Implementation Details
- **Framework**: FastAPI
- **Database**: PostgreSQL (SQLAlchemy).
- **Filtering**: Advanced query support for filtering alerts by `org_id`, `severity`, `status`, and `user_id`.

## 7. Future Enhancements
- **Automated Playbooks**: Integration with SOAR (Security Orchestration, Automation, and Response) platforms to execute pre-defined mitigation scripts based on alert type.
- **Alert Correlation**: Using ML to group multiple related alerts (e.g., a series of failed logins followed by a large file download) into a single "Security Incident".
- **Predictive Alerting**: Identifying trends in LOW/MEDIUM alerts to predict and prevent a CRITICAL incident before it occurs.
