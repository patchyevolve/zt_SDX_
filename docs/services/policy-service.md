# Policy Service: Dynamic Access Control & Governance Report

## 1. Overview
The **Policy Service** is the **Policy Decision Point (PDP)** of the ZT-SDX Zero Trust architecture. It translates high-level security requirements into real-time access decisions. By decoupling policy logic from application code, ZT-SDX allows security administrators to update access rules across the entire enterprise without redeploying services.

## 2. Theoretical Framework: Beyond RBAC
While traditional systems rely solely on Role-Based Access Control (RBAC), ZT-SDX implements a hybrid model that includes **Attribute-Based Access Control (ABAC)** and **Risk-Adaptive Access Control (RAdAC)**.

### 2.1 Role-Based Access Control (RBAC)
- **Static Roles**: Predefined roles (e.g., `SUPER_ADMIN`, `SECURITY_ADMIN`, `USER`).
- **Inheritance**: (Planned) Roles can inherit permissions from other roles, simplifying management in large organizations.

### 2.2 Attribute-Based Access Control (ABAC)
- **Resource Sensitivity**: Policies are defined based on the sensitivity of the data (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `SECRET`).
- **Environmental Context**: (Planned) Access can be restricted based on the user's department, time of day, or geo-location.

### 2.3 Risk-Adaptive Access Control (RAdAC)
- **Live Risk Scores**: The most innovative feature of ZT-SDX. Every policy evaluation includes the user's current risk score from the **Risk Service**.
- **Dynamic Thresholds**: A user may have permission to download a file, but that permission is automatically revoked or upgraded to MFA if their risk score exceeds the policy's defined threshold.

## 3. The Evaluation Engine
The policy evaluator (`app/engine/evaluator.py`) uses a "Waterfall" logic to ensure maximum security:

1. **Existence Check**: If no policy exists for the user's role, access is **DENIED** (Default Deny).
2. **Resource Scope**: Verifies that the target resource's sensitivity level is explicitly allowed for this role.
3. **Risk Threshold Analysis**:
   - If `Risk Score < Threshold`: Access is **ALLOWED**.
   - If `Risk Score >= Threshold`: Access is upgraded to **MFA_REQUIRED**.
   - If `Risk Score >> Threshold`: Access is **DENIED** (based on system-wide safety caps).
4. **Device Trust Verification**: If the policy requires a "Trusted Device" but the user is on an unrecognized machine, access is upgraded to **MFA_REQUIRED**.

## 4. Policy Management & Seeding
To prevent "Policy Drift" and ensure a consistent security posture:
- **Immutable Policy Records**: Changes to policies are versioned and logged in the **Audit Service**.
- **The Seed Endpoint**: `POST /policy/seed` allows administrators to reset all roles to the enterprise's "Security Baseline." This is critical during disaster recovery or initial system deployment.

## 5. Implementation Details
- **Data Model**: The `Policy` model stores allowed sensitivity levels as a JSONB list, allowing for flexible, non-hierarchical permission sets.
- **Performance**: Evaluation is purely rule-based and performs no external I/O (other than the initial policy fetch), ensuring sub-millisecond decision times.
- **Caching**: Policies are cached in **Redis** with a short TTL to balance performance with the need for immediate policy updates.

## 6. Security Governance
The Policy Service provides the tools necessary for modern security governance:
- **Visibility**: `GET /policy/list` provides a complete view of the enterprise's access landscape.
- **Granularity**: Policies can be tuned at the organization level, allowing different tenants to have different security appetites.

## 7. Future Enhancements
- **Policy as Code (PaC)**: Integration with OPA (Open Policy Agent) or Rego for even more complex boolean logic and cross-service policy synchronization.
- **Automated Policy Discovery**: Using ML to analyze audit logs and suggest "Least Privilege" policies based on actual user behavior.
- **Conflict Resolution**: Advanced logic to handle overlapping or conflicting policies in complex organizational hierarchies.
