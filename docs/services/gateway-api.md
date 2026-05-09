# Gateway API: The Zero Trust Enforcement Report

## 1. Overview
The **Gateway API** is the primary entry point and the **Policy Enforcement Point (PEP)** for the ZT-SDX system. It is responsible for orchestrating the "Security Gauntlet"—a multi-stage verification process that every request must pass through before reaching its destination. By centralizing security logic in the Gateway, ZT-SDX ensures consistent policy application across all microservices.

## 2. Architectural Design: The Security Gauntlet
The Gateway implements a middleware-based pipeline that enforces security at multiple layers of the OSI model (Layer 4 to Layer 7).

### 2.1 Layer 7: IDS Shield Middleware
The first line of defense is the **IDS Shield**. It inspects request metadata and content to detect application-layer attacks.
- **Inference**: Calls the **IDS Service** (CNNFOLE) for every request.
- **Fail-Open Policy**: To maintain availability, the shield fails open if the IDS is down, but logs the event for later audit.
- **Bypass Paths**: Health checks (`/health`) and documentation (`/docs`) are bypassed to ensure monitoring and developer productivity are never interrupted.

### 2.2 Layer 7: Authentication & Authorization
- **JWT Validation**: Every request (except public routes) must carry a valid JWT. The Gateway validates the signature, expiry, and `org_id` isolation.
- **Risk Integration**: For sensitive operations, the Gateway fetches the user's latest risk score from the **Risk Service**. This score is then used in the policy evaluation.
- **RBAC/ABAC**: The Gateway calls the **Policy Service** to verify that the User's Role is permitted to perform the Action on the Resource, given their current Risk Score.

### 2.3 Layer 4/7: Rate Limiting & Protection
- **Redis-Backed Limiting**: Uses a sliding-window algorithm in Redis to prevent DoS and brute-force attacks on sensitive endpoints (e.g., `/login`, `/upload`).
- **IP Reputation**: (Planned) Integration with threat feeds to block known malicious IPs at the Gateway level.

## 3. Request Orchestration & Proxying
The Gateway uses an asynchronous **httpx** client to proxy requests to internal services. This "Backend-for-Frontend" (BFF) pattern allows the Gateway to:
- **Consolidate Responses**: Aggregate data from multiple services into a single response for the frontend.
- **Hide Internal Topology**: Downstream service URLs and ports are never exposed to the client.
- **Standardize Errors**: Transform internal microservice errors into clean, consistent API responses for the user.

## 4. API Reference & Security Contracts

### 4.1 Authentication Gateways
- `POST /login`: Orchestrates credentials check, risk analysis, and MFA challenge generation.
- `POST /verify-otp`: Finalizes the authentication handshake.

### 4.2 File Operations
- `POST /upload`: The most complex flow. Orchestrates IDS, Risk, Policy, and File storage services.
- `GET /files/{id}/download`: Verifies access rights and risk thresholds before streaming file content.

### 4.3 Administrative Controls
- `POST /provision`: Allows admins to onboard users into the multi-tenant system.
- `POST /policy/seed`: A "Safe Mode" endpoint to reset the system's security posture to a known-good baseline.

## 5. Observability & Auditing
The Gateway is the primary source of events for the **Audit Service**.
- **Decision Logging**: Every `ALLOW`, `DENY`, or `BLOCK` decision is logged with full context (User ID, IP, Risk Score, Policy ID).
- **Latency Tracking**: Monitors the performance of downstream services, providing early warning of potential bottlenecks or failures.

## 6. Security Hardening
- **CORS Configuration**: Strict origin validation based on environment variables.
- **Header Security**: Automatically injects security headers (HSTS, CSP, X-Frame-Options) into all responses.
- **Timeout Management**: Aggressive timeouts (500ms for IDS, 2s for others) prevent a slow microservice from causing a cascade failure in the Gateway.

## 7. Future Roadmap
- **GraphQL Integration**: Moving from REST to GraphQL for more efficient data retrieval and even more granular access control.
- **WAF Integration**: Adding a dedicated Web Application Firewall (WAF) layer before the Gateway for even deeper packet inspection.
- **Zero-Knowledge Proofs**: Exploring the use of ZK-Proofs for authentication to enhance user privacy.
