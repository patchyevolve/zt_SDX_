import json
import os

from fastapi import APIRouter, Depends, File as UploadFileType, HTTPException, Request, Response, UploadFile
from pydantic import BaseModel

from app.api.schemas import (
    ActivateRequest,
    AddDepartmentRequest,
    CreateOrgRequest,
    CreateShareRequest,
    LoginRequest,
    ProvisionRequest,
    RefreshRequest,
    VerifyOtpRequest,
)
from app.clients import alert_client, audit_client, auth_client, file_client, org_client, policy_client, risk_client
from app.clients.queue_client import enqueue
from app.security.rate_limit import check_rate_limit
from app.security.roles import get_token, require_min_privilege, require_roles

router = APIRouter(tags=["gateway"])

ACCESS_TOKEN_MAX_AGE = 900      # 15 min — matches JWT expiry
REFRESH_TOKEN_MAX_AGE = 28800   # 8 hr — matches refresh TTL


def _set_auth_cookies(response: Response, data: dict):
    """Set HttpOnly cookies from login/refresh response data."""
    secure = os.getenv("COOKIE_SECURE", "false").lower() == "true"
    if data.get("access_token"):
        response.set_cookie(
            key="access_token",
            value=data["access_token"],
            httponly=True,
            secure=secure,
            samesite="lax",
            max_age=ACCESS_TOKEN_MAX_AGE,
            path="/",
        )
    if data.get("refresh_token"):
        response.set_cookie(
            key="refresh_token",
            value=data["refresh_token"],
            httponly=True,
            secure=secure,
            samesite="lax",
            max_age=REFRESH_TOKEN_MAX_AGE,
            path="/api/refresh",
        )


def _clear_auth_cookies(response: Response):
    """Clear auth cookies on logout."""
    for key, path in (("access_token", "/"), ("refresh_token", "/api/refresh")):
        response.delete_cookie(key=key, path=path)


# ─── Auth ─────────────────────────────────────────────────────────────────────

@router.post("/login", summary="Login with email + password")
async def login(request: Request, body: LoginRequest):
    # Rate limit: 30 login attempts per minute per IP (dev-friendly)
    check_rate_limit(request, key_prefix="login", limit=30, window=60)
    data = await auth_client.login(
        email=body.email,
        password=body.password,
        device_fingerprint=body.device_fingerprint,
    )
    response = Response(
        content=json.dumps(data),
        media_type="application/json",
    )
    _set_auth_cookies(response, data)
    return response


@router.post("/verify-otp", summary="Verify MFA OTP")
async def verify_otp(request: Request, body: VerifyOtpRequest):
    # Rate limit: 5 OTP attempts per minute per IP
    check_rate_limit(request, key_prefix="otp", limit=5, window=60)
    data = await auth_client.verify_otp(
        challenge_id=body.challenge_id,
        otp=body.otp,
    )
    response = Response(
        content=json.dumps(data),
        media_type="application/json",
    )
    _set_auth_cookies(response, data)
    return response


@router.post("/logout", summary="Logout — revoke session")
async def logout(request: Request):
    """Logout works without a valid access token.
    
    Reads the refresh_token cookie to revoke the session on the auth service.
    Always clears cookies — safe to call with expired tokens.
    """
    refresh_token_str = request.cookies.get("refresh_token")
    if refresh_token_str:
        try:
            await auth_client.revoke_refresh_token(refresh_token=refresh_token_str)
        except Exception:
            pass
    response = Response(
        content=json.dumps({"message": "Logged out"}),
        media_type="application/json",
    )
    _clear_auth_cookies(response)
    return response


@router.post("/refresh", summary="Rotate access token using refresh token")
async def refresh_token(request: Request):
    refresh_token_str = request.cookies.get("refresh_token")
    if not refresh_token_str:
        raise HTTPException(status_code=401, detail="No refresh token")
    data = await auth_client.refresh_token(refresh_token=refresh_token_str)
    response = Response(
        content=json.dumps(data),
        media_type="application/json",
    )
    _set_auth_cookies(response, data)
    return response


@router.get("/me", summary="Get current user profile")
async def get_current_user(token: str = Depends(get_token)):
    return await auth_client.me(token)


# ─── Device management ────────────────────────────────────────────────────────

@router.post("/auth/devices/register", summary="Register a device fingerprint")
async def register_device(device_fingerprint: str, token: str = Depends(get_token)):
    import httpx as _httpx
    from app.clients.config import AUTH_URL as _AUTH_URL
    async with _httpx.AsyncClient(timeout=5.0) as c:
        r = await c.post(
            f"{_AUTH_URL}/auth/devices/register",
            params={"device_fingerprint": device_fingerprint},
            headers={"Authorization": f"Bearer {token}"},
        )
    return r.json()


@router.get("/auth/devices", summary="List registered devices for current user")
async def list_devices(token: str = Depends(get_token)):
    import httpx as _httpx
    from app.clients.config import AUTH_URL as _AUTH_URL
    async with _httpx.AsyncClient(timeout=5.0) as c:
        r = await c.get(
            f"{_AUTH_URL}/auth/devices",
            headers={"Authorization": f"Bearer {token}"},
        )
    return r.json()


# ─── Bootstrap — first-time setup ────────────────────────────────────────────

class RegisterRequest(BaseModel):
    email: str
    password: str
    role: str = "SUPER_ADMIN"
    department: str = "security"


@router.post("/auth/register", summary="Bootstrap — register first SUPER_ADMIN")
async def register_admin(body: RegisterRequest, request: Request):
    """
    First-time setup endpoint. Creates a SUPER_ADMIN account.
    No auth required — intended for initial platform setup only.
    After the first SUPER_ADMIN is created, the auth-service rejects further
    unauthenticated registrations.
    """
    check_rate_limit(request, key_prefix="register", limit=5, window=60)
    return await auth_client.register(
        email=body.email,
        password=body.password,
        role=body.role,
        department=body.department,
    )


@router.post("/policy/seed", summary="Seed default policies (run once after setup)")
async def seed_policies():
    """Seed default RBAC policies for all roles. Safe to call multiple times."""
    async with __import__("httpx").AsyncClient() as client:
        from app.clients.config import POLICY_URL
        response = await client.post(f"{POLICY_URL}/policy/seed")
    return response.json()


# ─── Provisioning — SUPER_ADMIN / SECURITY_ADMIN only ────────────────────────

@router.post("/provision", summary="Provision a new employee (admin only)")
async def provision_employee(
    body: ProvisionRequest,
    user: dict = Depends(require_roles(["SUPER_ADMIN", "SECURITY_ADMIN"])),
):
    return await auth_client.provision_employee(
        org_id=body.org_id,
        email=body.email,
        role_name=body.role_name,
        department_name=body.department_name,
    )


@router.post("/activate", summary="Activate account using code from provisioning email")
async def activate_account(body: ActivateRequest):
    return await auth_client.activate_account(
        activation_code=body.activation_code,
        password=body.password,
    )


# ─── Files ────────────────────────────────────────────────────────────────────

@router.post("/upload", summary="Upload a file (multipart/form-data)")
async def upload(
    request: Request,
    file: UploadFile = UploadFileType(...),
    sensitivity: str = "INTERNAL",
    token: str = Depends(get_token),
):
    """
    sensitivity: PUBLIC | INTERNAL | CONFIDENTIAL | SECRET (default: INTERNAL)
    """
    check_rate_limit(request, key_prefix="upload", limit=30, window=60)

    user = await auth_client.me(token)
    if "id" not in user:
        raise HTTPException(status_code=401, detail="Invalid token")

    valid_sensitivities = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET"]
    sensitivity = sensitivity.upper()
    if sensitivity not in valid_sensitivities:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid sensitivity '{sensitivity}'. Must be one of: {', '.join(valid_sensitivities)}",
        )

    # ── Score FILE_UPLOAD event via risk-service ──────────────────────────────
    # Use the live user risk score for the policy check, not a hardcoded 0.
    risk_result = await risk_client.score_event(
        user_id=user["id"],
        event="FILE_UPLOAD",
        ip=request.client.host if request.client else None,
        sensitivity=sensitivity,
        token=token,
    )
    user_risk_score = int(risk_result.get("risk_score", 0))
    # ─────────────────────────────────────────────────────────────────────────

    # Policy check — uses live risk score from risk-service
    decision = await policy_client.evaluate(
        role=user["role"],
        resource=sensitivity,
        action="UPLOAD",
        clearance_level=user.get("clearance_level", 1),
        risk_score=user_risk_score,
    )

    if decision["decision"] != "ALLOW":
        raise HTTPException(
            status_code=403,
            detail={
                **decision,
                "risk_score": user_risk_score,
                "message": f"Your role '{user['role']}' cannot upload {sensitivity} files (risk score: {user_risk_score}).",
            },
        )

    content = await file.read()

    uploaded = await file_client.upload(
        owner_id=user["id"],
        org_id=user.get("org_id"),
        filename=file.filename or "unknown",
        content=content,
        content_type=file.content_type or "application/octet-stream",
        sensitivity=sensitivity,
    )

    if "id" not in uploaded:
        raise HTTPException(status_code=400, detail=uploaded.get("detail", "File upload failed"))

    enqueue({
        "file_id": uploaded["id"],
        "owner_id": user["id"],
        "filename": uploaded["filename"],
        "stored_name": uploaded["stored_name"],
        "mime_type": uploaded["mime_type"],
        "sensitivity": sensitivity,
        "action": "SCAN",
    })

    await audit_client.log(
        actor=user["id"],
        action="FILE_UPLOAD",
        resource=uploaded["id"],
        ip=request.client.host if request.client else "gateway",
        result="SUCCESS",
    )

    return {
        "file": uploaded,
        "risk_score": user_risk_score,
        "message": "Upload successful. DLP scan queued.",
    }


@router.get("/files", summary="List files for current organization")
async def list_files(token: str = Depends(get_token)):
    user = await auth_client.me(token)
    # Organization-wide file exchange: list all files in the user's organization
    return await file_client.list_files(org_id=user.get("org_id"))


@router.get("/files/{file_id}", summary="Get file metadata")
async def get_file(file_id: str, token: str = Depends(get_token)):
    await auth_client.me(token)
    return await file_client.get_file(file_id=file_id)


@router.get("/files/{file_id}/download", summary="Download a file (decrypted, streamed)")
async def download_file(request: Request, file_id: str, token: str = Depends(get_token)):
    user = await auth_client.me(token)

    file_meta = await file_client.get_file(file_id=file_id)
    file_sensitivity = file_meta.get("sensitivity", "INTERNAL") if isinstance(file_meta, dict) else "INTERNAL"

    # ── Score FILE_DOWNLOAD event via risk-service ────────────────────────────
    # This updates the user's running risk profile AND gives us the live score
    # to pass to the policy engine — replacing the stale file-level risk_score.
    risk_result = await risk_client.score_event(
        user_id=user["id"],
        event="FILE_DOWNLOAD",
        ip=request.client.host if request.client else None,
        sensitivity=file_sensitivity,
        token=token,
    )
    user_risk_score = int(risk_result.get("risk_score", 0))
    # ─────────────────────────────────────────────────────────────────────────

    decision = await policy_client.evaluate(
        role=user["role"],
        resource=file_sensitivity,
        action="DOWNLOAD",
        clearance_level=user.get("clearance_level", 1),
        risk_score=user_risk_score,
    )

    if decision["decision"] != "ALLOW":
        raise HTTPException(
            status_code=403,
            detail={
                **decision,
                "risk_score": user_risk_score,
            },
        )

    result = await file_client.download_file(file_id=file_id, user_id=user["id"], org_id=user.get("org_id"))

    # Propagate errors from file-service (quarantined, not found, wrong owner)
    if isinstance(result, dict) and "detail" in result:
        status = result.get("status_code", 403)
        raise HTTPException(status_code=status, detail=result["detail"])

    await audit_client.log(
        actor=user["id"],
        action="FILE_DOWNLOAD",
        resource=file_id,
        ip=request.client.host if request.client else "gateway",
        result="SUCCESS",
    )

    return result


# ─── Shares ───────────────────────────────────────────────────────────────────

@router.post("/shares", summary="Create a share link for a file")
async def create_share(request: Request, body: CreateShareRequest, token: str = Depends(get_token)):
    user = await auth_client.me(token)

    # ── Score SHARE_CREATED event via risk-service ────────────────────────────
    risk_result = await risk_client.score_event(
        user_id=user["id"],
        event="SHARE_CREATED",
        ip=request.client.host if request.client else None,
        token=token,
    )
    user_risk_score = int(risk_result.get("risk_score", 0))

    # Block share creation if user risk is CRITICAL
    if risk_result.get("recommended_action") == "DENY":
        raise HTTPException(
            status_code=403,
            detail=f"Share creation blocked. User risk score {user_risk_score} is too high.",
        )
    # ─────────────────────────────────────────────────────────────────────────

    result = await file_client.create_share(
        file_id=body.file_id,
        recipient_email=body.recipient_email,
        expiry_hours=body.expiry_hours,
        max_downloads=body.max_downloads,
        device_lock=body.device_lock,
        watermark=body.watermark,
    )

    if "detail" in result and "status_code" in result:
        raise HTTPException(status_code=result["status_code"], detail=result["detail"])
    if "detail" in result and "share_id" not in result:
        raise HTTPException(status_code=400, detail=result["detail"])

    await audit_client.log(
        actor=user["id"],
        action="SHARE_CREATED",
        resource=body.file_id,
        ip=request.client.host if request.client else "gateway",
        result="SUCCESS",
    )

    return result


@router.get("/shares/{share_token}", summary="Download file via share link (no auth required)")
async def download_via_share(share_token: str):
    result = await file_client.download_via_share(share_token=share_token)

    # Propagate errors from file-service (exhausted, expired, not found, quarantined)
    if isinstance(result, dict) and "detail" in result:
        status = result.get("status_code", 403)
        raise HTTPException(status_code=status, detail=result["detail"])

    await audit_client.log(
        actor="anonymous",
        action="SHARE_DOWNLOAD",
        resource=share_token,
        ip="gateway",
        result="SUCCESS",
    )

    return result


# ─── Risk — SECURITY_ADMIN / SUPER_ADMIN only ────────────────────────────────

@router.get("/risk/user/{user_id}", summary="Get risk profile for a user")
async def get_user_risk_profile(
    user_id: str,
    token: str = Depends(get_token),
    user: dict = Depends(require_roles(["SUPER_ADMIN", "SECURITY_ADMIN"])),
):
    """
    Returns the current risk profile for any user.
    Proxies to risk-service GET /risk/user/{user_id}/profile.
    """
    return await risk_client.get_user_risk(user_id=user_id, token=token)


@router.get("/risk/alerts", summary="Get risk alerts (all users)")
async def get_risk_alerts(
    token: str = Depends(get_token),
    user: dict = Depends(require_roles(["SUPER_ADMIN", "SECURITY_ADMIN"])),
):
    """
    Returns recent risk alerts from risk-service.
    """
    from app.clients.config import RISK_URL
    import httpx
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.get(
                f"{RISK_URL}/risk/alerts",
                headers={"Authorization": f"Bearer {token}"},
            )
            resp.raise_for_status()
            return resp.json()
    except Exception:
        return []


# ─── Audit — SECURITY_ADMIN / AUDITOR / SUPER_ADMIN only ─────────────────────

@router.get("/audit/events", summary="List audit log events")
async def get_audit_events(
    limit: int = 100,
    offset: int = 0,
    action: str | None = None,
    search: str | None = None,
    token: str = Depends(get_token),
    user: dict = Depends(require_roles(["SUPER_ADMIN", "SECURITY_ADMIN", "AUDITOR"])),
):
    """
    Returns audit events scoped to the current admin's organization.
    Re-fetches user from auth-service to get the latest org_id (JWT may be stale).
    If no org_id found, returns empty list — never leaks other orgs' events.
    action: filter by action type
    search: case-insensitive search across actor, action, resource, ip, result
    """
    # Always re-fetch to get latest org_id — JWT may be stale if org was just created
    fresh_user = await auth_client.me(token)
    org_id = fresh_user.get("org_id")

    # No org yet → return empty, never leak other orgs' data
    if not org_id:
        return []

    # Fetch all users in this org to build the actor filter
    actor_ids = [fresh_user.get("id")]  # always include the admin themselves
    try:
        import httpx as _httpx
        from app.clients.config import AUTH_URL as _AUTH_URL
        async with _httpx.AsyncClient(timeout=3.0) as c:
            r = await c.get(f"{_AUTH_URL}/auth/users", params={"org_id": org_id})
            if r.status_code == 200:
                org_users = r.json()
                if org_users:  # only override if we got actual users back
                    actor_ids = [u["id"] for u in org_users if "id" in u]
    except Exception:
        pass  # Fall back to just the admin's own events

    # Remove None/empty values — must have at least one ID to filter
    actor_ids = [a for a in actor_ids if a]
    # Always include "anonymous" for share downloads (no auth required)
    if "anonymous" not in actor_ids:
        actor_ids.append("anonymous")
    if not actor_ids:
        return []  # No users found, return empty rather than all events

    return await audit_client.list_events(limit=limit, offset=offset, actor_ids=actor_ids, action=action, search=search)


@router.get("/audit/verify", summary="Verify audit chain integrity")
async def verify_audit_chain(
    user: dict = Depends(require_roles(["SUPER_ADMIN", "SECURITY_ADMIN", "AUDITOR"])),
):
    return await audit_client.verify_chain()


# ─── Alerts — SECURITY_ADMIN / SUPER_ADMIN only ───────────────────────────────

@router.get("/alerts", summary="List security alerts")
async def get_alerts(
    limit: int = 100,
    offset: int = 0,
    user: dict = Depends(require_roles(["SUPER_ADMIN", "SECURITY_ADMIN"])),
):
    return await alert_client.list_alerts(limit=limit, offset=offset)


# ─── Organizations — SUPER_ADMIN only ────────────────────────────────────────

@router.post("/orgs", summary="Create a new organization")
async def create_org(
    body: CreateOrgRequest,
    token: str = Depends(get_token),
    user: dict = Depends(require_roles(["SUPER_ADMIN"])),
):
    data, status_code = await org_client.create_org(
        name=body.name,
        domain=body.domain,
        legal_name=body.legal_name,
        industry=body.industry,
        country=body.country,
        size=body.size,
    )
    if status_code >= 400:
        raise HTTPException(status_code=status_code, detail=data.get("detail", "Failed to create organization"))

    # Link this org to the creating user so GET /orgs filters correctly
    org_id = data.get("id")
    user_id = user.get("id") or user.get("sub")
    if org_id and user_id:
        import httpx as _httpx
        from app.clients.config import AUTH_URL as _AUTH_URL
        try:
            async with _httpx.AsyncClient(timeout=3.0) as c:
                await c.patch(
                    f"{_AUTH_URL}/auth/users/{user_id}/org",
                    params={"org_id": org_id},
                )
        except Exception:
            pass  # Non-fatal — org was created, link can be set manually

    return data


@router.get("/orgs", summary="List all organizations")
async def list_orgs(
    token: str = Depends(get_token),
    user: dict = Depends(require_roles(["SUPER_ADMIN", "SECURITY_ADMIN"])),
):
    """
    Returns only the orgs this admin owns.
    SUPER_ADMIN sees their own org only.
    If they have no org yet (just registered), returns empty list.
    """
    # Re-fetch the user from auth-service to get the latest org_id
    # (JWT may be stale if org was just created this session)
    fresh_user = await auth_client.me(token)
    org_id = fresh_user.get("org_id")

    all_orgs = await org_client.list_orgs()
    if not isinstance(all_orgs, list):
        return []

    if org_id:
        return [o for o in all_orgs if o.get("id") == org_id]

    # No org yet — return empty, not all orgs
    return []


@router.get("/orgs/{org_id}", summary="Get organization details")
async def get_org(
    org_id: str,
    user: dict = Depends(require_min_privilege(60)),
):
    return await org_client.get_org(org_id)


@router.get("/orgs/{org_id}/departments", summary="List departments in an organization")
async def get_departments(
    org_id: str,
    user: dict = Depends(require_min_privilege(20)),
):
    return await org_client.get_departments(org_id)


@router.post("/orgs/{org_id}/departments", summary="Add a department to an organization")
async def add_department(
    org_id: str,
    body: AddDepartmentRequest,
    user: dict = Depends(require_roles(["SUPER_ADMIN", "SECURITY_ADMIN"])),
):
    return await org_client.add_department(org_id=org_id, name=body.name)


# ─── File Delete ──────────────────────────────────────────────────────────────

@router.delete("/files/{file_id}", summary="Delete a file")
async def delete_file(request: Request, file_id: str, token: str = Depends(get_token)):
    user = await auth_client.me(token)
    result = await file_client.delete_file(file_id=file_id)

    await audit_client.log(
        actor=user["id"],
        action="FILE_DELETE",
        resource=file_id,
        ip=request.client.host if request.client else "gateway",
        result="SUCCESS",
    )

    return result

# ─── Users (admin) ────────────────────────────────────────────────────────────

@router.get("/users", summary="List all users in the current admin's org")
async def list_users(token: str = Depends(get_token)):
    """Returns all users. Admin sees their org's users."""
    user = await auth_client.me(token)
    org_id = user.get("org_id")
    async with __import__("httpx").AsyncClient() as client:
        from app.clients.config import AUTH_URL
        params = {}
        if org_id:
            params["org_id"] = org_id
        response = await client.get(f"{AUTH_URL}/auth/users", params=params)
    return response.json()


# ─── Shares (admin) ───────────────────────────────────────────────────────────

@router.get("/shares", summary="List all active share links")
async def list_shares(token: str = Depends(get_token)):
    """Returns all share links for files owned by the current user."""
    user = await auth_client.me(token)
    async with __import__("httpx").AsyncClient() as client:
        from app.clients.config import FILE_URL
        response = await client.get(
            f"{FILE_URL}/files/shares/list",
            params={"owner_id": user["id"]},
        )
    return response.json()


@router.delete("/shares/{share_id}", summary="Revoke a share link")
async def revoke_share(
    share_id: str,
    request: Request,
    user: dict = Depends(require_roles(["SUPER_ADMIN", "SECURITY_ADMIN"])),
):
    """Revoke an active share link. Only SUPER_ADMIN and SECURITY_ADMIN can do this."""
    result = await file_client.revoke_share(share_id=share_id)
    # Log the revocation
    await audit_client.log(
        actor=user["id"],
        action="SHARE_REVOKED",
        resource=share_id,
        ip=request.client.host if request.client else "gateway",
        result="SUCCESS",
    )
    return result


# ─── Risk profiles (admin) ────────────────────────────────────────────────────

@router.get("/risk/users", summary="List risk profiles for all users (admin only)")
async def list_risk_profiles(
    user: dict = Depends(require_roles(["SUPER_ADMIN", "SECURITY_ADMIN"])),
):
    """Returns risk profiles from the risk service for all users."""
    async with __import__("httpx").AsyncClient(timeout=3.0) as client:
        from app.clients.config import RISK_URL
        try:
            response = await client.get(f"{RISK_URL}/risk/profiles")
            return response.json()
        except Exception:
            return {"profiles": [], "error": "Risk service unavailable"}
