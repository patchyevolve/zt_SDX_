# Auth Service: Identity & Access Management (IAM) Deep Dive

## 1. Overview
The **Auth Service** is the cornerstone of the ZT-SDX identity layer. It provides a robust, multi-tenant framework for managing users, organizations, and sessions. In a Zero Trust environment, identity is the new perimeter, and the Auth Service ensures that this perimeter is dynamic and context-aware.

## 2. Architectural Design
The service is built on a stateless microservices pattern using **FastAPI**. It leverages **PostgreSQL** for relational data persistence and **Redis** for high-speed session management and rate limiting.

### 2.1 Identity Hierarchy
The system implements a rigid organizational hierarchy:
- **Organization**: The top-level tenant. Data and users are strictly isolated at this level.
- **Department**: Logical groupings within an organization (e.g., Engineering, HR, Finance).
- **Role**: A set of permissions assigned to a user (e.g., `SUPER_ADMIN`, `USER`).
- **User**: The individual identity, linked to a role and department.

## 3. Security Implementation
### 3.1 Credential Protection
- **Hashing**: All passwords are hashed using **Argon2**, the winner of the Password Hashing Competition. It provides superior resistance against GPU-based brute-force attacks and side-channel timing attacks.
- **Salting**: Unique, cryptographically secure salts are generated for every user.

### 3.2 Authentication Flows
#### 3.2.1 Multi-Factor Authentication (MFA)
ZT-SDX implements a "Step-up" MFA model. While users can enable MFA globally, the system can dynamically force an MFA challenge based on the current **Risk Score**.
- **Challenge-Response**: Uses a `challenge_id` stored in Redis to link the OTP to a specific login attempt.
- **Expiry**: OTPs are short-lived (default: 5 minutes) to prevent replay attacks.

#### 3.2.2 Session Management (JWT)
The service issues two types of tokens:
- **Access Token**: Short-lived (15-60 mins), contains the user's role, org_id, and **current risk score**.
- **Refresh Token**: Long-lived (8-24 hours), used to rotate access tokens without re-authenticating. Refresh tokens are hashed and stored in Redis for instant revocation.

### 3.3 Device Intelligence
The Auth Service tracks **Device Fingerprints**. When a user logs in from an unrecognized device:
1. A `NEW_DEVICE_LOGIN` event is triggered.
2. The Risk Service increases the session risk score.
3. The user may be required to verify their identity via MFA.

## 4. API Specification & Logic

### 4.1 Login Lifecycle (`POST /auth/login`)
1. **Verification**: Checks credentials against the Argon2 hash.
2. **Account Status**: Verifies the account is not `SUSPENDED` or `PENDING_ACTIVATION`.
3. **Risk Analysis**: Calls the Risk Service to determine the initial session risk.
4. **Decision**:
   - `Risk < 30`: Issue tokens immediately.
   - `30 <= Risk < 60`: Issue MFA challenge.
   - `Risk >= 60`: Block login (Return 403).

### 4.2 Provisioning Workflow
Admin-led onboarding ensures a controlled entry into the system:
1. `POST /org/provision`: Admin creates a user record with a specific role and department.
2. An **Activation Code** is generated and sent to the user.
3. `POST /org/activate`: User provides the code and sets their password, moving the status from `PENDING` to `ACTIVE`.

## 5. Security Hardening & Resilience
- **Brute-Force Protection**: Implements an exponential backoff and account lockout after 5 failed attempts (tracked in Redis).
- **Session Revocation**: The `revoked_user:{id}` key in Redis allows for instant, system-wide termination of all sessions for a compromised account.
- **Audit Integration**: Every login attempt (Success/Failure/MFA) is logged to the Audit Service with the associated IP and device metadata.
