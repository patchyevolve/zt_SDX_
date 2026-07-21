# ZT-SDX — Viva / Showcase Q&A Guide

> Complete question bank for teacher, external examiner, and judge questions.
> Covers theory, implementation specifics, code-level details, and system design.

---

## SECTION 1: PROJECT OVERVIEW & ZERO TRUST

**Q1. What is ZT-SDX and what problem does it solve?**

ZT-SDX stands for Zero Trust Secure Document Exchange. It is an enterprise platform that lets organizations upload, store, share, and audit sensitive documents with strict security controls. The problem it solves is that traditional document systems trust users once they're inside the network — if one account is compromised, an attacker can access everything. ZT-SDX never trusts anyone by default. Every single request — even from inside the system — is authenticated, checked for permissions, scored for risk, and inspected for threats before anything happens.

---

**Q2. What is Zero Trust Architecture? Explain the principle.**

Zero Trust is a security model based on the principle "never trust, always verify." It was formalized by NIST in Special Publication 800-207. The core idea is:

- **No implicit trust** — being inside the network doesn't grant access
- **Verify every request** — every API call must prove identity and authorization
- **Least privilege** — users get only the minimum access they need
- **Assume breach** — design as if attackers are already inside

In ZT-SDX, this means: even if you have a valid JWT token, the system still checks your role, your current risk score, your device trust level, and whether the IDS has flagged your IP — all on every request.

---

**Q3. How is Zero Trust different from traditional perimeter security?**

Traditional security is like a castle with a moat — once you're inside the walls, you're trusted. Zero Trust is like having a security guard at every door inside the building. In traditional systems, a VPN or firewall is the only barrier. Once bypassed, attackers move freely. In Zero Trust, every service, every endpoint, every file access requires fresh verification. There is no "inside" — the network location means nothing.

---

**Q4. What is a microservices architecture and why did you use it?**

A microservices architecture splits an application into small, independent services that each do one thing. Instead of one big application, we have 9 separate services: auth, file, policy, audit, risk, alert, IDS, worker, and gateway. Each service has its own codebase, can be deployed independently, and communicates over HTTP.

We used it because: isolation (a bug in one service doesn't crash others), scalability (scale individual services independently), security (services only expose what they need), and maintainability (each service is small and focused).

---

**Q5. What is an API Gateway and what does it do in your system?**

The API gateway is the single entry point for all external traffic. Nothing can reach any internal service directly. The gateway: runs the IDS shield, enforces rate limiting, validates JWT tokens, checks RBAC, routes to the correct service, and propagates errors with correct HTTP status codes. Think of it as a security checkpoint at the entrance of a building.

---

---

## SECTION 2: CRYPTOGRAPHY — THEORY & IMPLEMENTATION

**Q6. What is the difference between symmetric and asymmetric encryption?**

**Symmetric encryption** uses the same key to encrypt and decrypt. It's fast and suitable for large data. Example: AES (Advanced Encryption Standard). The challenge is key distribution — how do you securely share the key?

**Asymmetric encryption** uses a key pair: a **public key** (shared with everyone) and a **private key** (kept secret). Data encrypted with the public key can only be decrypted with the private key. Example: RSA, ECC. It's slower but solves the key distribution problem.

In ZT-SDX, we use **symmetric encryption (AES-256-GCM)** for file encryption because files can be gigabytes — asymmetric encryption would be too slow. We use **asymmetric concepts** in JWT signing (HMAC-SHA256 is technically symmetric but the secret is only on the server).

---

**Q7. What is a public key and private key? How do they work together?**

Think of a public key as a padlock and a private key as the key to that padlock. Anyone can put a message in a box and lock it with your padlock (public key). But only you have the key (private key) to open it.

Mathematically, they're based on problems that are easy in one direction but computationally infeasible to reverse — like multiplying two large prime numbers (easy) vs. factoring the result back into primes (extremely hard). RSA uses this. ECC uses the discrete logarithm problem on elliptic curves.

In HTTPS (which protects our frontend-to-gateway communication), the server has a private key. The browser uses the server's public key to encrypt a session key, which the server decrypts with its private key. Then both sides use that session key for symmetric encryption.

---

**Q8. What is AES-256-GCM? Break down each part.**

**AES** — Advanced Encryption Standard. A symmetric block cipher that operates on 128-bit blocks of data. It's the global standard for symmetric encryption, approved by NIST.

**256** — The key size in bits. AES supports 128, 192, or 256-bit keys. 256-bit means 2^256 possible keys — brute forcing is computationally impossible with current technology.

**GCM** — Galois/Counter Mode. This is the mode of operation that turns AES (a block cipher) into a stream cipher AND adds authentication. GCM provides:
- **Confidentiality** — the data is encrypted
- **Integrity** — a 16-byte authentication tag is computed over the ciphertext; if anyone tampers with the ciphertext, the tag won't match and decryption fails
- **Authenticity** — proves the ciphertext was created by someone with the key

So AES-256-GCM gives you encryption + tamper detection in one operation. This is called **Authenticated Encryption with Associated Data (AEAD)**.

---

**Q9. What is a nonce and why is it important in AES-GCM?**

A nonce (Number used ONCE) is a random value used in encryption to ensure that the same plaintext encrypted twice produces different ciphertext. In AES-GCM, the nonce is 12 bytes (96 bits).

Why it matters: if you encrypt two files with the same key AND the same nonce, an attacker can XOR the two ciphertexts together and cancel out the keystream, potentially recovering both plaintexts. This is catastrophic.

In ZT-SDX, we generate a fresh random nonce for every encryption operation using `os.urandom(12)`. The nonce is stored alongside the ciphertext (it doesn't need to be secret, just unique).

```python
nonce = os.urandom(12)  # 96-bit random nonce
aesgcm = AESGCM(dek)
ciphertext = aesgcm.encrypt(nonce, plaintext, None)
```

---

**Q10. What is SHA-256? What is it used for in your project?**

SHA-256 (Secure Hash Algorithm 256-bit) is a cryptographic hash function. It takes any input and produces a fixed 256-bit (32-byte) output called a digest or hash. Properties:

- **Deterministic** — same input always gives same output
- **One-way** — you cannot reverse a hash to get the original input
- **Collision-resistant** — it's computationally infeasible to find two different inputs with the same hash
- **Avalanche effect** — changing one bit of input completely changes the output

In ZT-SDX, SHA-256 is used for:
1. **File integrity** — we compute `SHA256(plaintext)` before encryption and store it. On download, we decrypt and recompute — if they don't match, the file was tampered with.
2. **Audit hash chain** — each audit log entry's hash is `SHA256(prev_hash + actor + action + resource + ip + result)`, creating a tamper-evident chain.
3. **Share token storage** — we store `SHA256(share_token)` in the database, not the token itself. If the database is breached, attackers can't use the hashes to download files.
4. **Refresh token storage** — same principle: `SHA256(refresh_token)` stored in Redis.

---

**Q11. What is a DEK (Data Encryption Key) and why use per-file DEKs?**

A DEK is a unique encryption key generated for each file. Instead of encrypting all files with one master key, each file gets its own random 32-byte key.

Why per-file DEKs?
- **Blast radius limitation** — if one DEK is compromised, only that one file is exposed, not all files
- **Key rotation** — you can re-encrypt a single file with a new DEK without touching others
- **Access control** — in a more advanced system, you could give different users access to different DEKs

In ZT-SDX:
```python
dek = generate_dek()  # os.urandom(32) — 256 random bits
ciphertext, nonce = encrypt(plaintext, dek)
dek_blob = pack_dek_blob(dek, nonce)  # base64(nonce + dek) stored in PostgreSQL
```

The DEK is stored in PostgreSQL alongside the file metadata. The ciphertext is stored in MinIO. An attacker needs BOTH to decrypt a file.

---

**Q12. What is the GCM authentication tag? What happens if it doesn't match?**

The GCM authentication tag is a 16-byte value computed over the ciphertext using a polynomial hash (GHASH) keyed with the encryption key. It's appended to the ciphertext automatically by the AESGCM library.

When decrypting, the library recomputes the tag from the ciphertext and compares it to the stored tag. If they don't match — meaning the ciphertext was modified — decryption raises a `cryptography.exceptions.InvalidTag` exception and returns nothing.

This means: if someone modifies even one byte of the encrypted file in MinIO, decryption will fail with an integrity error. In ZT-SDX, we catch this:

```python
try:
    return aesgcm.decrypt(nonce, ciphertext, None)
except Exception:
    raise HTTPException(500, "DECRYPTION_FAILURE: file could not be decrypted")
```

---

**Q13. What is Argon2id and why is it better than MD5 or SHA-256 for passwords?**

Argon2id is a password hashing algorithm that won the Password Hashing Competition (PHC) in 2015. It's specifically designed to be slow and memory-intensive, making brute force attacks impractical.

Why MD5/SHA-256 are bad for passwords:
- They're designed to be FAST — a GPU can compute billions of SHA-256 hashes per second
- An attacker with a leaked database can try billions of password guesses per second

Argon2id is designed to be:
- **Memory-hard** — requires large amounts of RAM (64MB by default), so you can't run millions of parallel attacks on a GPU
- **Time-hard** — configurable number of iterations
- **Side-channel resistant** — the "id" variant combines Argon2i (data-independent) and Argon2d (data-dependent) for resistance to both timing attacks and GPU attacks

In ZT-SDX: `hash_password(password)` uses argon2-cffi with default parameters. Even if the database is breached, cracking the passwords would take years per password.

---

**Q14. What is a cryptographic hash chain? How does your audit log use it?**

A hash chain is a sequence where each element includes the hash of the previous element. This creates a tamper-evident structure — you can't modify a historical entry without invalidating all subsequent entries.

In ZT-SDX's audit service:
```
entry_0: prev_hash = "GENESIS", hash = SHA256("GENESIS" + actor + action + ...)
entry_1: prev_hash = entry_0.hash, hash = SHA256(entry_0.hash + actor + action + ...)
entry_2: prev_hash = entry_1.hash, hash = SHA256(entry_1.hash + actor + action + ...)
```

To verify: recompute every hash from scratch and check that each entry's `prev_hash` matches the previous entry's `hash`. If anyone modifies entry_5, its hash changes, which means entry_6's `prev_hash` no longer matches, which means entry_6's hash changes, and so on — the entire chain from entry_5 onwards is invalidated.

This is the same principle used in blockchain technology.

---

**Q15. What is chunked encryption and why did you implement it?**

Standard AES-256-GCM requires the entire plaintext in memory to encrypt it. For a 5GB file, that means 5GB of RAM just for encryption — which would crash the service.

Chunked encryption splits the file into 4MB chunks and encrypts each chunk independently with the same DEK but a unique nonce:

```python
for i in range(0, len(plaintext), CHUNK_SIZE):  # CHUNK_SIZE = 4MB
    chunk = plaintext[i:i + CHUNK_SIZE]
    nonce = os.urandom(12)  # unique nonce per chunk
    ct = aesgcm.encrypt(nonce, chunk, None)
    chunks.append(nonce + ct)
```

The wire format stores the chunk count and each chunk's length, so decryption knows exactly how to reassemble:
```
[chunk_count: 4 bytes][chunk_len: 4 bytes][nonce: 12 bytes][ciphertext+tag][...]
```

Files < 4MB use standard single-pass encryption. Files ≥ 4MB automatically use chunked mode. The `dek_wrapped` field in the database has a `CHUNKED:` prefix to indicate which mode was used.

---

---

## SECTION 3: AUTHENTICATION & JWT

**Q16. What is JWT? How does it work?**

JWT stands for JSON Web Token. It's a compact, URL-safe way to represent claims (pieces of information) between two parties. A JWT has three parts separated by dots:

```
header.payload.signature
eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c
```

- **Header** — base64-encoded JSON: `{"alg": "HS256", "typ": "JWT"}`
- **Payload** — base64-encoded JSON with claims: `{"sub": "user_id", "role": "EMPLOYEE", "exp": 1234567890}`
- **Signature** — `HMAC-SHA256(base64(header) + "." + base64(payload), secret_key)`

To verify a JWT, the server recomputes the signature using its secret key and checks it matches. If someone tampers with the payload (e.g., changes role from EMPLOYEE to SUPER_ADMIN), the signature won't match and the token is rejected.

In ZT-SDX, JWTs contain: user_id, email, role, org_id, session_id, risk_score, and expiry (15 minutes).

---

**Q17. What is the difference between an access token and a refresh token?**

**Access token** — short-lived (15 minutes in ZT-SDX). Sent with every API request in the `Authorization: Bearer <token>` header. If stolen, it expires quickly.

**Refresh token** — long-lived (8 hours in ZT-SDX). Used ONLY to get a new access token when the current one expires. Stored securely (httpOnly cookie in production, localStorage in our demo). Never sent to API endpoints directly.

The flow:
1. Login → get access token (15min) + refresh token (8hr)
2. Make API calls with access token
3. Access token expires → use refresh token to get new access token
4. Refresh token expires → must log in again

This limits the damage if an access token is stolen — it expires in 15 minutes. The refresh token is stored as a SHA-256 hash in Redis, so even if Redis is breached, the hashes can't be used directly.

---

**Q18. What is refresh token rotation and why is it important?**

Refresh token rotation means: every time you use a refresh token to get a new access token, the old refresh token is deleted and a new one is issued.

Why it matters: if an attacker steals your refresh token and uses it, the legitimate user's next refresh attempt will fail (the token was already consumed). This alerts the system that the token was stolen.

In ZT-SDX:
```python
# Delete old refresh token hash from Redis
rdb.delete(f"refresh:{old_hash}")
# Issue new refresh token
new_refresh = create_refresh_token(...)
new_hash = hashlib.sha256(new_refresh.encode()).hexdigest()
rdb.setex(f"refresh:{new_hash}", 28800, str(user.id))
```

If the old token is used again after rotation, `rdb.get(f"refresh:{old_hash}")` returns None → 401 Unauthorized.

---

**Q19. How does MFA (Multi-Factor Authentication) work in your system?**

MFA is triggered when the user's risk score is ≥ 30 (configurable via `RISK_MFA_THRESHOLD`) or when `mfa_enabled` is set on their account.

Flow:
1. User logs in with email + password (first factor)
2. System detects MFA is required
3. System generates a 6-digit OTP: `otp = str(random.randint(100000, 999999))`
4. OTP stored in Redis with 5-minute TTL: `rdb.setex(f"otp:{challenge_id}", 300, otp)`
5. Pre-generated access + refresh tokens also stored in Redis (so they're ready when OTP is verified)
6. Response returns `{otp_required: true, challenge_id: "...", otp: "..."}` (demo mode — production sends via SMS/email)
7. User submits OTP via `POST /verify-otp`
8. System validates OTP from Redis, retrieves pre-generated tokens, cleans up Redis keys
9. Returns tokens to user

The pre-generation of tokens is important: it ensures the tokens issued after OTP verification are the same ones that were created at login time (same session_id, same risk_score).

---

**Q20. What is account lockout and how did you implement it?**

Account lockout prevents brute force attacks by disabling an account after too many failed login attempts.

In ZT-SDX:
```python
attempt_key = f"login_attempts:{user_id}"
attempts = int(rdb.get(attempt_key) or 0)

if not verify_password(password, password_hash):
    new_count = attempts + 1
    rdb.setex(attempt_key, 900, str(new_count))  # 15-minute window
    
    if new_count >= 5:  # MAX_LOGIN_ATTEMPTS
        user.status = "SUSPENDED"
        db.commit()
        raise HTTPException(403, "Account locked after 5 failed attempts")
    
    raise HTTPException(401, f"Invalid credentials. {5 - new_count} attempts remaining")
```

The counter is stored in Redis with a 15-minute TTL. After 5 failures, the user's status is set to SUSPENDED in PostgreSQL. A SUPER_ADMIN must manually reactivate the account.

---

**Q21. What is device fingerprinting and how does it affect risk scoring?**

Device fingerprinting is the process of identifying a specific browser/device based on its characteristics. In ZT-SDX, the frontend can send a `device_fingerprint` string with the login request (a hash of browser properties like user agent, screen resolution, timezone, etc.).

The auth service:
1. Checks if this fingerprint has been seen before for this user
2. If new: `is_new_device = True`, creates a Device record with `trusted = False`
3. If known: updates `last_seen` timestamp

The device trust level affects the risk score:
- Trusted device: `device_trust_score = 70` (low risk)
- Known but untrusted: `device_trust_score = 50`
- Unknown device: `device_trust_score = 40` (higher risk)
- New device login: sends `NEW_DEVICE_LOGIN` event to risk service (+15 to risk score)

---

---

## SECTION 4: FASTAPI & BACKEND IMPLEMENTATION

**Q22. What is FastAPI and why did you choose it over Flask or Django?**

FastAPI is a modern Python web framework for building APIs. Key advantages over Flask/Django:

- **Async support** — built on Starlette/ASGI, supports `async def` natively. Critical for our system where the gateway makes multiple concurrent HTTP calls to downstream services.
- **Automatic validation** — uses Pydantic models to validate request/response data automatically. If a required field is missing, FastAPI returns a 422 error automatically.
- **Auto-generated docs** — Swagger UI at `/docs` and ReDoc at `/redoc` are generated automatically from the code.
- **Type hints** — Python type annotations are used for validation, documentation, and IDE support.
- **Performance** — comparable to Node.js and Go for I/O-bound workloads.

Flask is synchronous by default (though async is possible). Django is a full-stack framework with ORM, templates, admin — too heavy for microservices.

---

**Q23. How do you define an API endpoint in FastAPI? Walk through the code.**

```python
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

router = APIRouter(prefix="/auth", tags=["auth"])

class LoginRequest(BaseModel):
    email: str
    password: str
    device_fingerprint: Optional[str] = None

@router.post("/login")
async def login(body: LoginRequest, db: Session = Depends(get_db)):
    user = get_user_by_email(db, body.email)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    # ... rest of logic
    return {"access_token": token, "token_type": "bearer"}
```

- `@router.post("/login")` — registers this function as a POST handler for `/auth/login`
- `body: LoginRequest` — FastAPI automatically parses the JSON body and validates it against the Pydantic model
- `db: Session = Depends(get_db)` — dependency injection: FastAPI calls `get_db()` and passes the result as `db`
- `raise HTTPException(401, ...)` — returns a 401 response with the detail message
- `return {...}` — FastAPI serializes the dict to JSON automatically

---

**Q24. What is dependency injection in FastAPI? How do you use it?**

Dependency injection is a pattern where a function declares what it needs, and the framework provides it. In FastAPI, `Depends()` is used.

Example — getting the current user from a JWT token:
```python
def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(HTTPBearer()),
    db: Session = Depends(get_db),
):
    token = credentials.credentials
    payload = verify_access_token(token)  # raises 401 if invalid
    user_id = payload.get("sub")
    
    if rdb.get(f"revoked_user:{user_id}"):
        raise HTTPException(401, "Token has been revoked")
    
    user = get_user_by_id(db, user_id)
    return user

@router.get("/me")
def me(current_user: User = Depends(get_current_user)):
    return {"id": str(current_user.id), "email": current_user.email}
```

FastAPI automatically calls `get_current_user()` before `me()`, passing the result as `current_user`. If `get_current_user` raises an HTTPException, `me()` never runs. This is how we enforce authentication on every protected endpoint.

---

**Q25. What is SQLAlchemy and how do you use it?**

SQLAlchemy is a Python ORM (Object-Relational Mapper). It lets you work with database tables as Python classes instead of writing raw SQL.

Model definition:
```python
from sqlalchemy import Column, String, Integer
from sqlalchemy.dialects.postgresql import UUID

class User(Base):
    __tablename__ = "users"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email = Column(String, unique=True, nullable=False)
    password_hash = Column(String, nullable=False)
    role = Column(String(64))
    status = Column(String, default="ACTIVE")
```

Querying:
```python
# Find user by email
user = db.query(User).filter(User.email == email).first()

# Create new user
user = User(email="test@test.com", password_hash=hash, role="EMPLOYEE")
db.add(user)
db.commit()
db.refresh(user)  # reload from DB to get generated fields like id, created_at
```

SQLAlchemy handles SQL generation, connection pooling, and transaction management. We use `get_db()` as a FastAPI dependency that yields a session and closes it after the request.

---

**Q26. What is Pydantic and how does it validate data?**

Pydantic is a Python library for data validation using type annotations. FastAPI uses it for request/response models.

```python
from pydantic import BaseModel, Field
from typing import Optional

class CreateShareRequest(BaseModel):
    file_id: str = Field(..., description="UUID of the file")
    recipient_email: str = Field(..., description="Recipient email")
    expiry_hours: int = Field(default=24, ge=1, le=720)  # 1-720 hours
    max_downloads: int = Field(default=1, ge=1, le=100)
    watermark: bool = Field(default=True)
```

If a request comes in with `expiry_hours: 0`, Pydantic raises a validation error (ge=1 means "greater than or equal to 1") and FastAPI returns a 422 Unprocessable Entity response automatically — no manual validation code needed.

---

**Q27. How does the gateway proxy requests to downstream services?**

The gateway uses `httpx` (async HTTP client) to forward requests to internal services. Each service has a dedicated client module:

```python
# apps/gateway-api/app/clients/auth_client.py
import httpx
from app.clients.config import AUTH_URL  # "http://auth-service:8000"

async def login(email: str, password: str, device_fingerprint=None):
    async with httpx.AsyncClient() as client:
        response = await client.post(
            f"{AUTH_URL}/auth/login",
            params={"email": email, "password": password},
        )
    if response.status_code >= 400:
        raise HTTPException(
            status_code=response.status_code,
            detail=response.json().get("detail", "Auth error")
        )
    return response.json()
```

The `AUTH_URL` is `http://auth-service:8000` — Docker DNS resolves `auth-service` to the container's IP. The gateway calls this function and returns the result to the browser. Error status codes are propagated correctly.

---

**Q28. What is async/await in Python and why does it matter for your system?**

`async/await` is Python's syntax for asynchronous programming. An `async def` function can be paused (with `await`) while waiting for I/O (like an HTTP call or database query), allowing other requests to be processed in the meantime.

Why it matters: the gateway makes multiple HTTP calls per request (auth service, risk service, policy service, file service, audit service). If these were synchronous, each request would block a thread while waiting. With async, one thread can handle hundreds of concurrent requests.

```python
@router.post("/upload")
async def upload(file: UploadFile, token: str = Depends(get_token)):
    user = await auth_client.me(token)          # async HTTP call
    risk = await risk_client.score_event(...)   # async HTTP call (concurrent possible)
    decision = await policy_client.evaluate(...)  # async HTTP call
    uploaded = await file_client.upload(...)    # async HTTP call
    await audit_client.log(...)                 # async HTTP call
    return {"file": uploaded}
```

Without async, each `await` would block the entire server. With async, while waiting for the auth service to respond, the server can process other requests.

---

**Q29. What is Redis and how do you use it in your project?**

Redis is an in-memory key-value store. It's extremely fast (microsecond latency) because everything is in RAM. In ZT-SDX, Redis is used for:

1. **Rate limiting** — sorted sets track request timestamps per IP
2. **Session/token storage** — refresh token hashes, OTP codes, revoked user markers
3. **Login attempt tracking** — `login_attempts:{user_id}` counter with 15-minute TTL
4. **Feature vectors** — risk service stores behavioral features with 1-hour TTL
5. **File scan queue** — Redis list used as a message queue for async DLP scanning

```python
import redis
rdb = redis.Redis(host="redis", port=6379, decode_responses=True)

# Store with TTL
rdb.setex("otp:challenge123", 300, "482910")  # expires in 5 minutes

# Get
otp = rdb.get("otp:challenge123")  # returns "482910" or None

# Delete
rdb.delete("otp:challenge123")
```

---

**Q30. What is MinIO and why use it instead of storing files in PostgreSQL?**

MinIO is an open-source object storage server compatible with the Amazon S3 API. It's designed for storing large binary files (objects) efficiently.

Why not PostgreSQL for files?
- PostgreSQL stores data in rows/columns — not optimized for large binary blobs
- Storing a 1GB file in PostgreSQL would bloat the database, slow down queries, and make backups huge
- MinIO is designed for exactly this: storing and retrieving large files efficiently with streaming support

In ZT-SDX, PostgreSQL stores file **metadata** (filename, size, sha256, sensitivity, status, dek_wrapped) and MinIO stores the **encrypted ciphertext**. An attacker needs both to decrypt a file.

```python
# Upload to MinIO
client.put_object(
    bucket_name="zt-files",
    object_name="uuid-filename.enc",
    data=BytesIO(ciphertext),
    length=len(ciphertext),
    content_type="application/octet-stream",
)

# Download from MinIO
response = client.get_object("zt-files", "uuid-filename.enc")
ciphertext = response.read()
```

---

---

## SECTION 5: RBAC, POLICY ENGINE & ACCESS CONTROL

**Q31. What is RBAC (Role-Based Access Control)?**

RBAC is an access control model where permissions are assigned to roles, and users are assigned to roles. Instead of giving each user individual permissions, you define what each role can do.

In ZT-SDX, there are 6 roles:
- SUPER_ADMIN — full access, manages org and users
- SECURITY_ADMIN — security monitoring, alerts, audit
- DEPT_HEAD — department management, CONFIDENTIAL files
- MANAGER — team management, INTERNAL files
- EMPLOYEE — standard user, PUBLIC and INTERNAL files
- AUDITOR — read-only audit log access

A user with role EMPLOYEE cannot access CONFIDENTIAL files — not because we check their name, but because their role doesn't have that permission. This is enforced at the policy service level.

---

**Q32. How does the policy engine work? Walk through an evaluation.**

The policy engine evaluates: `f(role, resource_sensitivity, action, risk_score) → ALLOW/DENY/MFA_REQUIRED`

```python
def evaluate_access(db, role, resource, action, clearance_level, risk_score):
    policy = find_matching_policy(db, role)
    
    if policy is None:
        return {"decision": "DENY", "reason": "NO_POLICY"}
    
    if resource not in policy.resource_sensitivity:
        return {"decision": "DENY", "reason": "RESOURCE_DENIED"}
    
    if risk_score >= policy.risk_score_lt:
        return {"decision": "MFA_REQUIRED", "reason": "HIGH_RISK"}
    
    if policy.device_trusted and not device_trusted:
        return {"decision": "MFA_REQUIRED", "reason": "UNTRUSTED_DEVICE"}
    
    return {"decision": "ALLOW", "reason": "POLICY_MATCH"}
```

Example: EMPLOYEE tries to download a CONFIDENTIAL file with risk_score=10:
1. Find policy for EMPLOYEE → found
2. Check "CONFIDENTIAL" in EMPLOYEE's allowed resources → `["PUBLIC", "INTERNAL"]` → NOT found
3. Return `{"decision": "DENY", "reason": "RESOURCE_DENIED"}`

The gateway receives DENY and returns 403 to the user.

---

**Q33. What is the difference between authentication and authorization?**

**Authentication** — verifying WHO you are. "Are you really Alice?" Proven by: password, JWT token, OTP.

**Authorization** — verifying WHAT you're allowed to do. "Alice, are you allowed to download this SECRET file?" Determined by: role, clearance level, risk score.

In ZT-SDX:
- Authentication happens at the gateway via JWT validation (`get_current_user` dependency)
- Authorization happens via `require_roles()` (checks role) and the policy service (checks role + resource + risk)

You can be authenticated (valid JWT) but not authorized (wrong role). You'll get 403 Forbidden, not 401 Unauthorized.

---

**Q34. What is the difference between 401 and 403 HTTP status codes?**

- **401 Unauthorized** — you are not authenticated. You need to provide credentials. "Who are you?"
- **403 Forbidden** — you are authenticated but not authorized. "I know who you are, but you can't do this."

In ZT-SDX:
- Invalid/expired JWT → 401
- Valid JWT but wrong role → 403
- Valid JWT, correct role, but file sensitivity too high → 403
- Valid JWT, correct role, but risk score too high → 403 (with MFA_REQUIRED detail)

---

**Q35. How do you enforce that an EMPLOYEE can't access CONFIDENTIAL files?**

Three layers of enforcement:

**Layer 1 — Frontend:** The sensitivity selector in the Files page only shows options appropriate for the user's role. An EMPLOYEE never sees "CONFIDENTIAL" as an upload option.

**Layer 2 — Gateway:** Before uploading, the gateway calls the policy service:
```python
decision = await policy_client.evaluate(
    role=user["role"],        # "EMPLOYEE"
    resource=sensitivity,     # "CONFIDENTIAL"
    action="UPLOAD",
    clearance_level=user.get("clearance_level", 1),
    risk_score=user_risk_score,
)
if decision["decision"] != "ALLOW":
    raise HTTPException(403, ...)
```

**Layer 3 — Policy service:** The EMPLOYEE policy has `resource_sensitivity = ["PUBLIC", "INTERNAL"]`. CONFIDENTIAL is not in the list → DENY.

Even if someone bypasses the frontend and sends a raw HTTP request, layers 2 and 3 still block it.

---

---

## SECTION 6: ML RISK SCORING & CNNFOLE

**Q36. What is CNNFOLE and what does it do?**

CNNFOLE stands for Convolutional Neural Network for Online Learning and Evaluation. It's the ML-based security intelligence system integrated into ZT-SDX. It serves two purposes:

1. **Risk Service** — CNN+RNN models score user behavioral events (logins, file operations) to compute a risk score that drives access decisions
2. **IDS Service** — The ThreatIntelligenceEngine inspects HTTP request metadata for network-level threats, maps them to MITRE ATT&CK techniques, and returns a threat level (INFO/LOW/MEDIUM/HIGH/CRITICAL)

The system was developed as a separate project (in the `CNNFOLE/` folder) and integrated into ZT-SDX via HTTP wrappers.

---

**Q37. What is a CNN (Convolutional Neural Network)? Why use it for security?**

A CNN is a type of neural network originally designed for image recognition. It uses convolutional layers that slide a filter over the input to detect local patterns — in images, these are edges and shapes; in network traffic, these are packet size patterns, port sequences, and flag combinations.

For security/IDS:
- Network traffic can be represented as a matrix of features (packet size, port, protocol, flags, entropy)
- CNNs excel at detecting spatial patterns in this feature matrix
- A DoS attack has a distinctive pattern: many packets, same destination port, high rate, low entropy
- A port scan has: many packets, sequential destination ports, SYN flags, low payload

The CNN learns these patterns from labeled training data (CICIDS, NSL-KDD datasets) and can recognize them in new traffic.

---

**Q38. What is an RNN (Recurrent Neural Network)? Why combine it with CNN?**

An RNN is a neural network designed for sequential data. Unlike CNNs which look at a snapshot, RNNs have memory — they process sequences and maintain a hidden state that captures what happened previously.

For security:
- A single packet might look normal
- But 1000 packets from the same IP in 10 seconds is a DDoS attack
- RNNs capture this temporal dependency — they "remember" the previous packets when evaluating the current one

CNN + RNN combination:
- **CNN** extracts features from each individual event (spatial patterns)
- **RNN** (specifically LSTM — Long Short-Term Memory) models the sequence of events over time (temporal patterns)
- Together they detect both "what does this event look like" AND "what has this user been doing recently"

---

**Q39. What is the hybrid scoring model in the risk service?**

The risk service uses a weighted combination of two scoring approaches:

**Rule Engine (60% weight):**
- Explicit rules based on security knowledge
- Example: `if failed_logins_1h > 5: score += 30`
- Fast, interpretable, no training data needed
- Good for known attack patterns

**ML Model (40% weight):**
- CNN+RNN trained on behavioral data
- Detects anomalies that don't match known rules
- Good for novel/zero-day behavioral patterns

Final score = `0.6 * rule_score + 0.4 * ml_score`

The hybrid approach is better than either alone: rules catch known patterns reliably, ML catches unknown patterns. If the ML model is unavailable, the system falls back to rules-only scoring (fail-open).

---

**Q40. What is a feature vector in the context of risk scoring?**

A feature vector is a numerical representation of a user's behavioral state. Instead of storing raw events, we maintain a compact summary of the user's recent behavior:

```python
class FeatureVector:
    failed_logins_1h: float      # failed login attempts in last hour
    failed_logins_24h: float     # failed login attempts in last 24 hours
    new_device: bool             # is this a new/unknown device?
    geo_distance_km: float       # distance from usual location
    rapid_download_count: float  # downloads in last hour
    secret_file_accesses: float  # SECRET file accesses
    denied_attempts: float       # access denied events
    device_trust: float          # device trust score (0-100)
```

This vector is the input to both the rule engine and the ML model. It's stored in Redis (hot cache, 1hr TTL) for fast access and PostgreSQL (cold storage, permanent history for model retraining).

---

**Q41. What is MITRE ATT&CK and how does the IDS use it?**

MITRE ATT&CK (Adversarial Tactics, Techniques, and Common Knowledge) is a globally accessible knowledge base of adversary tactics and techniques based on real-world observations. It's organized as a matrix of:
- **Tactics** — the "why" (e.g., Initial Access, Lateral Movement, Exfiltration)
- **Techniques** — the "how" (e.g., T1190 Exploit Public-Facing Application, T1071 Application Layer Protocol)

In ZT-SDX's IDS service, when a threat is detected, the ThreatIntelligenceEngine maps it to MITRE techniques:

```python
intelligence = _engine.process_attack(event)
mitre = intelligence.get("mitre_mapping", {})
techniques = mitre.get("techniques", [])
fired_rules = [t.get("name", "") for t in techniques]
# e.g., ["T1190 Exploit Public-Facing Application", "T1071.001 Web Protocols"]
```

This gives security analysts structured, standardized threat intelligence rather than just "something looks suspicious."

---

**Q42. What is behavioral baselining and anomaly detection?**

Behavioral baselining means learning what "normal" looks like for a user or system, then flagging deviations as anomalies.

In ZT-SDX:
- The `BehavioralBaseline` class in CNNFOLE tracks per-IP and per-host statistics
- It builds a profile: typical packet sizes, typical request rates, typical ports accessed
- When a new event arrives, it compares against the baseline
- Significant deviations (e.g., request rate 10x higher than usual) are flagged as anomalies

The `detect_zero_day` method specifically looks for patterns that don't match any known attack signature but are statistically anomalous — this is how zero-day attacks (previously unknown attacks) can be detected even without a signature.

---

## SECTION 7: FRONTEND — REACT & IMPLEMENTATION

**Q43. What is React and how does it work?**

React is a JavaScript library for building user interfaces. It uses a component-based architecture where the UI is broken into reusable pieces called components. Each component manages its own state and renders HTML based on that state.

Key concepts:
- **Components** — functions that return JSX (HTML-like syntax in JavaScript)
- **State** — data that changes over time; when state changes, React re-renders the component
- **Props** — data passed from parent to child components
- **Hooks** — functions like `useState`, `useEffect`, `useContext` that add functionality to components

```jsx
function FileCard({ file }) {
    const [downloading, setDownloading] = useState(false);
    
    const handleDownload = async () => {
        setDownloading(true);
        await downloadFile(file.id);
        setDownloading(false);
    };
    
    return (
        <div>
            <span>{file.filename}</span>
            <button onClick={handleDownload} disabled={downloading}>
                {downloading ? "Downloading..." : "Download"}
            </button>
        </div>
    );
}
```

---

**Q44. What is Vite and why use it instead of Create React App?**

Vite is a modern frontend build tool. It serves files using native ES modules during development (no bundling needed), making the dev server start in milliseconds. For production, it uses Rollup for optimized bundling.

Advantages over Create React App (CRA):
- **Speed** — dev server starts in ~300ms vs 10-30 seconds for CRA
- **Hot Module Replacement (HMR)** — changes appear in the browser instantly without full page reload
- **Smaller output** — better tree-shaking and code splitting
- **Proxy support** — built-in proxy configuration for API calls

In ZT-SDX, Vite's proxy routes all `/api/*` calls to the gateway:
```typescript
// vite.config.ts
server: {
    proxy: {
        "/api": {
            target: "http://gateway-api:8000",
            changeOrigin: true,
            rewrite: (path) => path.replace(/^\/api/, ""),
        },
    },
}
```

So `api.get("/files")` in the frontend becomes `GET http://gateway-api:8000/files` — the browser never talks directly to the gateway.

---

**Q45. What is React Context and how do you use it for authentication?**

React Context is a way to share state across components without passing props through every level of the component tree. It's like a global variable that any component can access.

In ZT-SDX, `AuthContext` stores the current user and provides `signIn`/`signOut` functions:

```jsx
// AuthContext.jsx
const AuthContext = createContext(null);

export function AuthProvider({ children }) {
    const [user, setUser] = useState(null);
    const [loading, setLoading] = useState(true);
    
    useEffect(() => {
        // On page load, check if there's a stored token
        const token = localStorage.getItem("access_token");
        if (token) {
            getMe().then(r => setUser(r.data)).catch(() => localStorage.clear());
        }
        setLoading(false);
    }, []);
    
    const signIn = (userData, access_token, refresh_token) => {
        localStorage.setItem("access_token", access_token);
        localStorage.setItem("refresh_token", refresh_token);
        setUser(userData);
    };
    
    return (
        <AuthContext.Provider value={{ user, loading, signIn, signOut }}>
            {children}
        </AuthContext.Provider>
    );
}

// Any component can access it:
const { user, signIn } = useAuth();  // useAuth = useContext(AuthContext)
```

---

**Q46. How does the auto-refresh token mechanism work in the frontend?**

The Axios interceptor in `client.js` automatically handles token expiry:

```javascript
api.interceptors.response.use(
    (r) => r,  // success — pass through
    async (err) => {
        if (err.response?.status === 401 && !err.config._retry) {
            err.config._retry = true;  // prevent infinite loop
            const refresh = localStorage.getItem("refresh_token");
            if (refresh) {
                try {
                    const { data } = await axios.post("/api/refresh", { refresh_token: refresh });
                    localStorage.setItem("access_token", data.access_token);
                    localStorage.setItem("refresh_token", data.refresh_token);
                    // Retry the original request with new token
                    err.config.headers.Authorization = `Bearer ${data.access_token}`;
                    return api(err.config);
                } catch {
                    // Refresh failed — log out
                    localStorage.clear();
                    window.location.href = "/login";
                }
            }
        }
        return Promise.reject(err);
    }
);
```

Flow: API call fails with 401 → interceptor catches it → tries to refresh token → if successful, retries the original request → user never sees the error. If refresh also fails, user is redirected to login.

---

**Q47. How is role-based routing implemented in the frontend?**

The `ProtectedRoute` component wraps pages that require authentication and specific roles:

```jsx
function ProtectedRoute({ children, roles }) {
    const { user, loading } = useAuth();
    
    if (loading) return <div>Loading...</div>;
    if (!user) return <Navigate to="/login" replace />;
    if (roles && !roles.includes(user.role)) return <Navigate to="/dashboard" replace />;
    
    return <Layout>{children}</Layout>;
}

// Usage in routing:
<Route path="/audit" element={
    <ProtectedRoute roles={["SUPER_ADMIN", "SECURITY_ADMIN", "AUDITOR"]}>
        <Audit />
    </ProtectedRoute>
} />
```

If an EMPLOYEE tries to navigate to `/audit`, they're redirected to `/dashboard`. The sidebar navigation also filters links based on role — EMPLOYEE never sees the Audit or Admin links.

---

**Q48. How does file download work in the browser? What is a Blob?**

When downloading a file, the browser needs to receive binary data and trigger a "Save As" dialog. This requires:

1. Making an API call with `responseType: "blob"` — tells Axios to treat the response as binary data
2. Creating a Blob object from the response data
3. Creating a temporary URL for the Blob
4. Programmatically clicking a hidden `<a>` tag to trigger the download
5. Cleaning up the temporary URL

```javascript
const handleDownload = async (id, filename) => {
    const r = await downloadFile(id);  // responseType: "blob"
    
    const blob = new Blob([r.data], { 
        type: r.headers["content-type"] || "application/octet-stream" 
    });
    const url = URL.createObjectURL(blob);  // creates blob:// URL
    
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();  // triggers browser download dialog
    document.body.removeChild(a);
    URL.revokeObjectURL(url);  // free memory
};
```

A **Blob** (Binary Large Object) is a JavaScript object representing raw binary data. `URL.createObjectURL(blob)` creates a temporary URL like `blob:http://localhost:5173/abc123` that the browser can use to access the data.

---

**Q49. How does the share link system work end-to-end?**

1. **Creation (authenticated):**
   - User clicks Share on an ACTIVE file
   - Frontend sends `POST /shares` with file_id, recipient_email, expiry_hours, max_downloads
   - Gateway scores the SHARE_CREATED event via risk service
   - File service generates a cryptographically random token: `secrets.token_urlsafe(32)`
   - Stores `SHA256(token)` in the database (not the token itself)
   - Returns the token to the user (shown once, copy it now)

2. **Download (no authentication required):**
   - Recipient receives the token (via email/message)
   - Makes `GET /shares/{token}` — no JWT needed
   - Gateway calls file service with the token
   - File service computes `SHA256(token)`, looks up the share record
   - Checks: status=ACTIVE, not expired, downloads_left > 0, file not quarantined
   - Decrements downloads_left, marks EXHAUSTED if 0
   - Decrypts file, verifies SHA-256 integrity, injects watermark header
   - Returns decrypted file bytes

The token is never stored in plaintext — only its hash. If the database is breached, attackers can't use the hashes to download files.

---

**Q50. What is DLP (Data Loss Prevention) and how does your scanner work?**

DLP is a set of tools and processes that detect and prevent unauthorized transmission of sensitive data. In ZT-SDX, the DLP scanner runs asynchronously after every file upload.

The scanner (`apps/worker-service/app/workers/scanner.py`) uses regex patterns to detect:

```python
PATTERNS = {
    "PAN_NUMBER": r"\b[4-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b",  # Visa/MC
    "AADHAAR": r"\b\d{4}\s\d{4}\s\d{4}\b",  # Indian national ID
    "SSN": r"\b\d{3}-\d{2}-\d{4}\b",  # US Social Security Number
    "API_KEY": r"(?i)(api[_-]?key|secret[_-]?key)\s*[:=]\s*['\"]?[\w-]{20,}",
    "PASSWORD": r"(?i)password\s*[:=]\s*['\"]?.{8,}",
}
```

If any pattern matches, the file is marked BLOCKED and a high risk score is assigned. If clean, the file is marked ACTIVE. The worker fetches the decrypted content from the file service's internal endpoint, scans it, then patches the file status via `PATCH /files/{id}/risk`.

---

---

## SECTION 8: DOCKER, DEPLOYMENT & INFRASTRUCTURE

**Q51. What is Docker and why use it?**

Docker is a containerization platform. A container packages an application with all its dependencies (Python version, libraries, config) into an isolated unit that runs the same way on any machine.

Why Docker for ZT-SDX:
- **Consistency** — "works on my machine" problem eliminated; same container runs in dev and production
- **Isolation** — each service runs in its own container; a crash in one doesn't affect others
- **Dependency management** — each service has its own Python version and packages; no conflicts
- **Easy deployment** — `docker compose up` starts all 13 services with one command
- **Networking** — Docker creates a private network; services communicate by name (`auth-service`, `redis`, etc.)

---

**Q52. What is Docker Compose and how does it work?**

Docker Compose is a tool for defining and running multi-container applications. You describe all services in a `docker-compose.yml` file:

```yaml
services:
  auth-service:
    build: ./apps/auth-service  # build from Dockerfile in this directory
    container_name: zt-auth
    env_file: .env              # load environment variables
    ports:
      - "8001:8000"             # host:container port mapping
    depends_on:
      - postgres
      - redis
  
  postgres:
    image: postgres:17          # use pre-built image
    environment:
      POSTGRES_DB: ztsdx
      POSTGRES_USER: ztadmin
```

`docker compose up` reads this file, builds images, creates containers, sets up networking, and starts everything in dependency order. `docker compose down` stops and removes all containers.

---

**Q53. What is a Dockerfile? How is your auth service containerized?**

A Dockerfile is a script that defines how to build a Docker image:

```dockerfile
FROM python:3.12-slim          # start from Python 3.12 base image

WORKDIR /service               # set working directory

COPY requirements.txt .        # copy dependency list
RUN pip install -r requirements.txt  # install dependencies

COPY . .                       # copy application code

CMD ["python", "main.py"]      # command to run when container starts
```

The `FROM python:3.12-slim` line means we start with a minimal Python 3.12 image. We install dependencies first (before copying code) so Docker can cache the dependency layer — if only code changes, Docker reuses the cached dependency layer and rebuilds faster.

---

**Q54. How do services communicate with each other inside Docker?**

Docker Compose creates a private bridge network. Each service gets a DNS name matching its service name in `docker-compose.yml`. Services communicate using these names:

```python
# In gateway-api/app/clients/config.py
AUTH_URL = os.getenv("AUTH_URL", "http://auth-service:8000")
FILE_URL = os.getenv("FILE_URL", "http://file-service:8000")
RISK_URL = os.getenv("RISK_URL", "http://risk-service:8000")
```

`http://auth-service:8000` — Docker DNS resolves `auth-service` to the container's internal IP. This only works inside the Docker network. From outside (your browser), you access `http://localhost:8000` (the gateway's exposed port).

No service except the gateway has an externally accessible port — they're only reachable from within the Docker network.

---

**Q55. What is an environment variable and why use `.env` files?**

Environment variables are key-value pairs set in the operating system that applications can read at runtime. They're used for configuration that changes between environments (dev/staging/production) or contains secrets.

In ZT-SDX, `.env` contains:
```
JWT_SECRET=some_long_random_secret_here
POSTGRES_PASSWORD=ztpassword
MINIO_ROOT_PASSWORD=password123
MAX_UPLOAD_MB=10240
```

Why `.env` files:
- **Security** — secrets are not hardcoded in source code (which might be committed to git)
- **Flexibility** — change database host without modifying code
- **12-factor app** — industry best practice for configuration

The `.env` file is listed in `.gitignore` so it's never committed. `.env.example` is committed as a template showing what variables are needed.

---

## SECTION 9: DATABASE & DATA MODELING

**Q56. What is PostgreSQL and why use it over MySQL or SQLite?**

PostgreSQL is an advanced open-source relational database. Advantages over alternatives:

vs **SQLite**: SQLite is file-based and single-writer — not suitable for multiple concurrent services. PostgreSQL handles thousands of concurrent connections.

vs **MySQL**: PostgreSQL has better support for complex queries, JSON columns, UUID primary keys, and stricter SQL compliance. It also has better support for concurrent writes.

In ZT-SDX, PostgreSQL is used because:
- UUID primary keys (native UUID type with `as_uuid=True`)
- Multiple services write concurrently (auth, file, audit, risk all write to the same DB)
- Complex queries (audit log filtering by actor list using `IN` clause)
- ACID transactions (critical for financial/security data)

---

**Q57. What is an ORM? What are the advantages and disadvantages?**

ORM (Object-Relational Mapper) maps database tables to Python classes. You write Python instead of SQL.

**Advantages:**
- No SQL injection risk (ORM parameterizes queries automatically)
- Database-agnostic (switch from PostgreSQL to MySQL by changing one config line)
- Python objects instead of raw tuples
- Automatic schema management

**Disadvantages:**
- Performance overhead for complex queries
- "N+1 query problem" — loading related objects can generate many queries
- Abstraction can hide what SQL is actually being executed
- Learning curve

In ZT-SDX, we use SQLAlchemy. For simple CRUD operations, the ORM is perfect. For the audit chain verification (which needs all logs in chronological order), we use a direct SQLAlchemy query that generates efficient SQL.

---

**Q58. What is a UUID and why use it as a primary key instead of an integer?**

UUID (Universally Unique Identifier) is a 128-bit number that's statistically guaranteed to be unique across all systems. Example: `550e8400-e29b-41d4-a716-446655440000`.

Why UUID over integer auto-increment:
- **Security** — integer IDs are sequential and predictable. If file ID 42 exists, an attacker can guess file IDs 41, 43, etc. UUIDs are random and unpredictable.
- **Distributed systems** — multiple services can generate IDs independently without coordination
- **No information leakage** — you can't tell how many records exist from the ID

In ZT-SDX:
```python
id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
```

`uuid.uuid4()` generates a random UUID. The `as_uuid=True` tells SQLAlchemy to store it as a native PostgreSQL UUID type (not a string).

---

**Q59. What is a database transaction and why is it important?**

A transaction is a sequence of database operations that are treated as a single unit — either ALL succeed or ALL fail. This is the "A" in ACID (Atomicity, Consistency, Isolation, Durability).

Example in ZT-SDX — provisioning an employee:
```python
# These three operations must all succeed or all fail
user = User(email=email, ...)
db.add(user)
db.commit()  # if this fails, user is not created

creds = Credentials(user_id=user.id, activation_code=code)
db.add(creds)

invitation = Invitation(org_id=org_id, email=email, ...)
db.add(invitation)
db.commit()  # if this fails, creds and invitation are not created
```

If the server crashes between creating the user and creating the credentials, the user would exist without credentials — they could never activate their account. Transactions prevent this inconsistency.

---

## SECTION 10: SECURITY CONCEPTS & THREAT MODELING

**Q60. What is STRIDE and how does your system protect against each threat?**

STRIDE is a threat modeling framework developed by Microsoft. Each letter represents a threat category:

**S — Spoofing** (pretending to be someone else)
→ Protection: JWT tokens with HMAC-SHA256 signatures; Argon2id password hashing; device fingerprinting

**T — Tampering** (modifying data)
→ Protection: AES-256-GCM authentication tag detects ciphertext tampering; SHA-256 file integrity check; audit hash chain detects log tampering

**R — Repudiation** (denying you did something)
→ Protection: Immutable audit log with hash chain; every action logged with actor, timestamp, IP

**I — Information Disclosure** (unauthorized data access)
→ Protection: AES-256-GCM encryption at rest; RBAC prevents unauthorized access; per-file DEKs limit blast radius

**D — Denial of Service** (making the system unavailable)
→ Protection: Redis sliding window rate limiting; IDS detects high request rates; account lockout prevents brute force

**E — Elevation of Privilege** (gaining higher permissions)
→ Protection: JWT role claims validated on every request; policy service enforces role-resource matrix; clearance levels prevent role escalation

---

**Q61. What is a man-in-the-middle attack and how do you prevent it?**

A man-in-the-middle (MITM) attack is when an attacker intercepts communication between two parties. For example, intercepting the login request to steal the password.

Prevention in ZT-SDX:
- **HTTPS/TLS** — all communication between browser and gateway should use TLS (in production). TLS encrypts the connection so intercepted traffic is unreadable.
- **JWT signature** — even if a JWT is intercepted, it can't be modified without invalidating the signature
- **Short token lifetime** — access tokens expire in 15 minutes; a stolen token has limited usefulness
- **Token revocation** — logout immediately invalidates the token via Redis

In our demo deployment, we use HTTP (not HTTPS) because it's a local development environment. In production, a reverse proxy (nginx) with TLS certificates would be placed in front of the gateway.

---

**Q62. What is SQL injection and how does SQLAlchemy prevent it?**

SQL injection is an attack where malicious SQL code is inserted into a query. Example:

```
# Vulnerable raw SQL:
query = f"SELECT * FROM users WHERE email = '{email}'"
# If email = "'; DROP TABLE users; --"
# Query becomes: SELECT * FROM users WHERE email = ''; DROP TABLE users; --'
```

SQLAlchemy prevents this by using **parameterized queries** — the user input is never concatenated into the SQL string:

```python
# SQLAlchemy generates: SELECT * FROM users WHERE email = $1
# The value is passed separately, never interpreted as SQL
user = db.query(User).filter(User.email == email).first()
```

The database driver handles the parameter substitution safely. Even if `email` contains SQL code, it's treated as a literal string value, not SQL syntax.

---

**Q63. What is a DDoS attack and how does your rate limiter protect against it?**

DDoS (Distributed Denial of Service) is an attack where many machines flood a server with requests, making it unavailable to legitimate users.

ZT-SDX's rate limiter uses a Redis sliding window:

```python
def check_rate_limit(request, key_prefix, limit, window):
    client_ip = request.client.host
    key = f"rate:{key_prefix}:{client_ip}"
    now = time.time()
    
    # Remove requests older than the window
    rdb.zremrangebyscore(key, 0, now - window)
    # Add current request
    rdb.zadd(key, {str(now): now})
    # Count requests in window
    count = rdb.zcard(key)
    
    if count > limit:
        raise HTTPException(429, "Rate limit exceeded")
```

If an IP sends more than 30 login requests per minute, they get HTTP 429 (Too Many Requests). The IDS also detects high request rates and can BLOCK the IP entirely if the rate is extreme.

---

**Q64. What is watermarking in the context of file sharing?**

Digital watermarking embeds identifying information into a file to track its origin. In ZT-SDX, we use metadata watermarking — we inject a header into the download response:

```python
watermark = f"{user_id}|{file_id}|{datetime.now().isoformat()}"
headers["X-Watermark"] = watermark
```

For share downloads:
```python
watermark = f"{share.recipient}|{share.id}|{datetime.now().isoformat()}"
```

This means: if a file is leaked, we can trace it back to exactly who downloaded it and when. The watermark is in the HTTP response header — in a production system, it would be embedded into the file content itself (e.g., invisible text in a PDF, metadata in an image).

---

**Q65. What is the principle of least privilege and how is it implemented?**

Least privilege means giving users only the minimum access they need to do their job — nothing more.

In ZT-SDX:
- **EMPLOYEE** can only access PUBLIC and INTERNAL files — not CONFIDENTIAL or SECRET
- **AUDITOR** can only read audit logs — cannot upload files, manage users, or see risk profiles
- **DEPT_HEAD** can access CONFIDENTIAL files but not SECRET
- No role can access another organization's data (org-scoped queries)
- Share tokens are single-use or limited-download — not permanent access

Implementation: the policy service's `resource_sensitivity` list for each role contains only the sensitivity levels that role is allowed to access. The gateway checks this on every file operation.

---

---

## SECTION 11: SYSTEM DESIGN & ARCHITECTURE QUESTIONS

**Q66. Why does the gateway re-fetch user data from the auth service instead of trusting the JWT?**

JWTs are stateless — once issued, they can't be revoked until they expire. If a user creates an organization after logging in, their JWT still has `org_id: null`. If we trusted the JWT, the audit log would show all events (no org filter) until the token expires.

By re-fetching from the auth service (`await auth_client.me(token)`), we always get the latest state from the database. This is a core Zero Trust principle: don't trust cached state, verify fresh.

The tradeoff is performance — one extra HTTP call per sensitive operation. We accept this because security is more important than saving 10ms.

---

**Q67. Why is the audit log scoped to the organization? How is it implemented?**

Each organization should only see its own audit events — a SUPER_ADMIN at Company A should not see Company B's file operations. This is data isolation, a fundamental multi-tenancy requirement.

Implementation:
1. Gateway fetches fresh user from auth service to get `org_id`
2. If no `org_id` → return empty list (new admin, no org yet)
3. Fetch all users in the org: `GET /auth/users?org_id={org_id}`
4. Build actor filter: `actor_ids = [user["id"] for user in org_users]`
5. Add "anonymous" for share downloads
6. Query audit service: `GET /audit/logs?actors=id1,id2,id3,anonymous`
7. Audit service uses SQL `WHERE actor IN (...)` to filter

```python
# audit_service.py
def list_logs(db, limit, offset, actor_ids=None):
    query = db.query(AuditLog)
    if actor_ids:
        query = query.filter(AuditLog.actor.in_(actor_ids))
    return query.order_by(AuditLog.created_at.desc()).offset(offset).limit(limit).all()
```

---

**Q68. What happens if the risk service is down? Does the system fail?**

No — the system is designed to fail open for the risk service. If the risk service is unavailable, the gateway uses a default low-risk score:

```python
try:
    risk_result = await risk_client.score_event(...)
except Exception:
    # Risk service unavailable — fail open with low risk
    risk_result = {"risk_score": 10, "level": "LOW", "recommended_action": "ALLOW"}
```

This means: if the risk service crashes, users can still log in and access files. The system degrades gracefully — it loses behavioral risk scoring but doesn't become unavailable.

The same principle applies to the IDS service — if it's down, all requests pass through (fail open). We never want a security service to become a single point of failure that takes down the entire platform.

---

**Q69. What is the worker service and why is it separate from the file service?**

The worker service handles asynchronous background tasks — specifically DLP scanning. It's separate because:

1. **Non-blocking** — DLP scanning can take seconds. If it ran synchronously in the file service, the upload API would hang for seconds waiting for the scan. By queuing the scan, the upload returns immediately.

2. **Scalability** — you can run multiple worker instances to process scans in parallel without scaling the file service

3. **Resilience** — if the worker crashes, files are still uploaded (just stay QUARANTINED). The worker can be restarted and will process the queue.

The queue is a Redis list:
```python
# File service: enqueue after upload
rdb.lpush("file_scan_queue", json.dumps({"file_id": id, "stored_name": name, ...}))

# Worker: poll the queue
job = rdb.brpop("file_scan_queue", timeout=5)  # blocks for 5 seconds if empty
```

`brpop` is a blocking pop — the worker waits for a job rather than busy-polling.

---

**Q70. How does the provisioning workflow work? Walk through the complete flow.**

Provisioning is how a SUPER_ADMIN adds new employees to the system without them needing to self-register.

**Step 1 — Admin provisions:**
```
POST /provision {org_id, email, role_name, department_name}
```
- Creates user with `status = PENDING_ACTIVATION` and empty `password_hash`
- Generates `activation_code = secrets.token_urlsafe(32)` (cryptographically random)
- Creates `Credentials` record with the code
- Creates `Invitation` record with 7-day expiry
- Returns `{activation_code: "...", expires_at: "..."}`

**Step 2 — Admin shares the code** with the employee (copy from the Admin panel, send via secure channel)

**Step 3 — Employee activates:**
```
POST /activate {activation_code: "...", password: "MyNewPassword"}
```
- Looks up `Credentials` by activation code where `activated = False`
- Checks `Invitation` not expired and not used
- Sets `user.password_hash = argon2id(password)`
- Sets `user.status = "ACTIVE"`
- Marks credentials and invitation as used

**Step 4 — Employee logs in** with their email and new password

The activation code is single-use — once activated, it can't be used again. The 7-day expiry prevents stale codes from being used.

---

## SECTION 12: TRICKY / ADVANCED QUESTIONS

**Q71. If someone steals the database, can they read the files?**

No — and this is a key security property of ZT-SDX. The database contains:
- File metadata (filename, size, sha256, sensitivity)
- `dek_wrapped` — the DEK encrypted as `base64(nonce + dek)`

The actual file content is in MinIO as ciphertext. To decrypt a file, you need BOTH:
1. The `dek_wrapped` from PostgreSQL (to get the DEK and nonce)
2. The ciphertext from MinIO

If only the database is stolen: you have the DEK but no ciphertext — nothing to decrypt.
If only MinIO is stolen: you have ciphertext but no DEK — can't decrypt.

An attacker needs to compromise BOTH systems simultaneously. This is defense in depth.

---

**Q72. If someone steals the Redis database, what can they do?**

Redis contains:
- Refresh token hashes (SHA-256 of the actual token)
- OTP codes (6-digit numbers, 5-minute TTL)
- Login attempt counters
- Rate limiting data
- Feature vectors (behavioral data)

What an attacker CAN'T do with stolen Redis data:
- Use refresh token hashes — they're hashes, not the actual tokens. You can't reverse SHA-256.
- Use OTP codes — they expire in 5 minutes and are single-use

What an attacker COULD do:
- See which users have active sessions (user IDs in Redis keys)
- See behavioral feature vectors (not directly harmful)
- Clear rate limiting data (allowing brute force — but they'd need network access too)

The most sensitive data (passwords, file content, DEKs) is NOT in Redis.

---

**Q73. Why do you store SHA-256 of the share token instead of the token itself?**

If we stored the plaintext token in the database and the database was breached, an attacker could use all the tokens to download all shared files.

By storing `SHA256(token)`:
- The database contains only hashes
- SHA-256 is one-way — you can't reverse a hash to get the token
- An attacker with the database can't download any files

When a user presents a token, we compute `SHA256(token)` and look it up:
```python
token_hash = hashlib.sha256(share_token.encode()).hexdigest()
share = db.query(Share).filter(Share.token_hash == token_hash).first()
```

This is the same principle used for password storage — never store the secret itself, only its hash.

---

**Q74. What would happen if two users uploaded the same file? Would they share the same ciphertext?**

No — each upload generates a fresh random DEK and nonce. Even if two users upload identical files:

- User A's upload: `dek_A = os.urandom(32)`, `nonce_A = os.urandom(12)` → `ciphertext_A`
- User B's upload: `dek_B = os.urandom(32)`, `nonce_B = os.urandom(12)` → `ciphertext_B`

`ciphertext_A ≠ ciphertext_B` even though the plaintext is identical. This is because AES-GCM is a randomized encryption scheme — the same plaintext encrypted twice produces different ciphertext.

This is actually a security feature: an attacker who sees two identical ciphertexts in MinIO can't conclude that the underlying files are the same.

---

**Q75. How do you ensure the audit log can't be tampered with by a database administrator?**

The hash chain makes tampering detectable, but it doesn't prevent a DBA from modifying records. A determined DBA could:
1. Modify a log entry
2. Recompute all subsequent hashes
3. Update all subsequent records

To truly prevent this, you'd need:
- **Append-only database** — PostgreSQL row-level security preventing UPDATE/DELETE on audit_logs
- **External witness** — periodically publish the latest hash to an external system (blockchain, certificate transparency log)
- **Write-once storage** — store audit logs in immutable object storage (AWS S3 with Object Lock)

In ZT-SDX, the hash chain detects tampering but doesn't prevent it by a privileged insider. This is a known limitation documented in the project report. For a production system, we'd add append-only constraints and external witnessing.

---

**Q76. What is the difference between encoding, encryption, and hashing?**

These are commonly confused:

**Encoding** — transforms data into a different format for transmission/storage. NOT for security. Anyone can decode it. Example: Base64 encodes binary data as ASCII text. `base64("hello") = "aGVsbG8="` — easily reversible.

**Encryption** — transforms data so only authorized parties can read it. Requires a key to decrypt. Example: AES-256-GCM. Reversible WITH the key, irreversible without it.

**Hashing** — one-way transformation. Cannot be reversed. Same input always gives same output. Example: SHA-256. Used for integrity verification and password storage.

In ZT-SDX:
- Base64 encoding: storing DEK blobs in PostgreSQL (encoding, not security)
- AES-256-GCM encryption: file content (security, reversible with DEK)
- SHA-256 hashing: file integrity, audit chain, token storage (security, irreversible)

---

**Q77. What is the difference between synchronous and asynchronous programming? Give an example from your code.**

**Synchronous** — operations execute one at a time. The next line waits for the current one to finish.

**Asynchronous** — operations can be started and the program continues. When the operation completes, a callback or continuation runs.

Example from ZT-SDX gateway upload:
```python
# Synchronous (bad for a web server):
user = auth_client.me(token)          # blocks for 50ms
risk = risk_client.score_event(...)   # blocks for 30ms
decision = policy_client.evaluate(...)  # blocks for 20ms
# Total: 100ms, server can't handle other requests during this time

# Asynchronous (what we use):
user = await auth_client.me(token)          # yields control while waiting
risk = await risk_client.score_event(...)   # yields control while waiting
decision = await policy_client.evaluate(...)  # yields control while waiting
# Total: still ~100ms, but server handles other requests during the waits
```

With async, a single Python thread can handle hundreds of concurrent requests because it yields control during I/O waits instead of blocking.

---

**Q78. What is CORS and why do you need it?**

CORS (Cross-Origin Resource Sharing) is a browser security mechanism that prevents JavaScript on one domain from making requests to a different domain.

Without CORS: if `http://evil.com` has JavaScript that tries to call `http://localhost:8000/login`, the browser blocks it.

With CORS: the server tells the browser which origins are allowed:
```python
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],  # only our frontend
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
```

In ZT-SDX, the gateway allows requests from `http://localhost:5173` (the Vite dev server). In production, this would be the actual domain of the frontend application.

---

## SECTION 13: QUICK-FIRE DEFINITIONS

**Q79. Define these terms in one sentence each:**

- **Zero Trust** — security model where no user or system is trusted by default; every request must be verified
- **JWT** — JSON Web Token; a signed token containing user claims, used for stateless authentication
- **AES** — Advanced Encryption Standard; symmetric block cipher used for encrypting data
- **GCM** — Galois/Counter Mode; AES mode that provides both encryption and authentication
- **SHA-256** — Secure Hash Algorithm producing a 256-bit digest; one-way, collision-resistant
- **Argon2id** — memory-hard password hashing algorithm; winner of the Password Hashing Competition
- **RBAC** — Role-Based Access Control; permissions assigned to roles, users assigned to roles
- **DLP** — Data Loss Prevention; scanning content for sensitive data patterns
- **DEK** — Data Encryption Key; per-file random key used to encrypt file content
- **Nonce** — Number used Once; random value ensuring same plaintext encrypts differently each time
- **HMAC** — Hash-based Message Authentication Code; uses a secret key to authenticate a message
- **ORM** — Object-Relational Mapper; maps database tables to programming language objects
- **ACID** — Atomicity, Consistency, Isolation, Durability; properties of reliable database transactions
- **UUID** — Universally Unique Identifier; 128-bit random identifier, unpredictable and globally unique
- **MITRE ATT&CK** — knowledge base of adversary tactics and techniques used for threat intelligence
- **CNN** — Convolutional Neural Network; detects spatial patterns in data
- **RNN/LSTM** — Recurrent Neural Network; models sequential/temporal patterns in data
- **Rate limiting** — restricting how many requests a client can make in a time window
- **Microservices** — architecture where an application is split into small, independent services
- **Docker** — containerization platform that packages applications with their dependencies
- **Redis** — in-memory key-value store; used for caching, sessions, and message queues
- **MinIO** — S3-compatible object storage; used for storing large binary files
- **Watermark** — embedded identifier in a file/response to track its origin
- **Hash chain** — sequence where each element includes the hash of the previous; tamper-evident
- **Fail open** — when a security check fails, allow the request (prioritize availability)
- **Fail closed** — when a security check fails, deny the request (prioritize security)

---

## SECTION 14: "HOW DID YOU BUILD THIS?" QUESTIONS

**Q80. How did you structure the project? Walk me through the folder structure.**

```
zt-SDX/
├── apps/
│   ├── gateway-api/        # Single entry point; routes all requests
│   ├── auth-service/       # Identity: login, register, provision, JWT
│   ├── file-service/       # Files: encrypt, store, share, download
│   ├── policy-service/     # RBAC: role × resource × risk → decision
│   ├── audit-service/      # Immutable hash-chained event log
│   ├── risk-service/       # ML risk scoring (CNN+RNN)
│   ├── alert-service/      # Security alert storage
│   ├── worker-service/     # Async DLP scanning
│   ├── ids-service/        # CNNFOLE IDS wrapper
│   └── frontend/           # React 18 + Vite SPA
├── CNNFOLE/                # ML system (CNN+RNN IDS + risk scoring)
├── infra/
│   └── postgres/init.sql   # Database schema initialization
├── docs/                   # Project documentation
├── docker-compose.yml      # Multi-service deployment
└── .env                    # Environment variables (secrets)
```

Each service follows the same internal structure:
```
service/
├── main.py              # FastAPI app, startup, router registration
├── app/
│   ├── api/             # Route handlers
│   ├── models/          # SQLAlchemy database models
│   ├── services/        # Business logic
│   ├── core/            # Config, database connection
│   └── security/        # Auth, JWT, dependencies
└── requirements.txt     # Python dependencies
```

---

**Q81. How did you test the system? What is your test coverage?**

We built a comprehensive automated integration test suite (`deeptest.py`) with 209 test cases across 17 sections. The tests run against the live Docker Compose stack — they make real HTTP requests and verify real responses.

The test suite covers:
- All 9 services health checks
- Complete auth flows (register, login, MFA, logout, token rotation, lockout)
- Organization and provisioning workflows
- File upload with all types and sensitivity levels
- DLP scan completion and status transitions
- File download with integrity verification
- Share link creation, download, exhaustion, expiry
- RBAC enforcement (all 6 roles × 4 sensitivity levels)
- Risk scoring and profile management
- Audit chain integrity and org-scoping
- IDS threat detection
- Rate limiting

Result: **209/209 tests passing (100%)**.

We also have a simpler `quicktest.py` for rapid smoke testing after changes.

---

**Q82. What was the hardest part of building this system?**

Several challenging aspects:

1. **Audit org-scoping** — the audit service has no concept of organizations (it just stores events). Making it return only the current admin's org's events required: re-fetching the user's org_id (JWT is stale), fetching all org users, building an actor filter, and passing it to the audit service. Getting this right without leaking data between orgs took several iterations.

2. **Error propagation** — the gateway proxies requests to 8 different services. Initially, errors from downstream services (404, 403, 409) were being swallowed and returned as 200 with an error body. Fixing every client to properly propagate HTTP status codes was tedious but critical.

3. **JWT staleness** — JWTs are issued at login time. If a user creates an org after logging in, their JWT still has `org_id: null`. The system needs to re-fetch fresh user state from the database for operations that depend on org_id. Identifying all the places where stale JWT data caused bugs took time.

4. **Chunked encryption** — implementing AES-256-GCM chunked encryption for large files required designing a wire format (chunk count + chunk lengths + nonce + ciphertext), ensuring backward compatibility with existing files, and testing that multi-chunk files decrypt correctly.

---

*End of Q&A Guide — 82 Questions covering all aspects of ZT-SDX*

---

> **Quick Reference:**
> - Sections 1-2: Project overview and cryptography theory
> - Sections 3-4: Authentication, JWT, FastAPI implementation
> - Sections 5-6: RBAC, policy engine, ML risk scoring
> - Sections 7-8: Frontend React, Docker deployment
> - Sections 9-10: Database, security concepts
> - Sections 11-12: System design, advanced/tricky questions
> - Sections 13-14: Quick definitions, "how did you build this"
