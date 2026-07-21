from typing import Optional

from fastapi import HTTPException

from app.clients.config import AUTH_URL
from app.clients.http_client import get_client

_client = get_client("auth", default_timeout=30.0)


def _raise_if_error(status_code: int, body: dict) -> dict:
    if status_code >= 400:
        raise HTTPException(
            status_code=status_code,
            detail=body.get("detail", f"Auth service error {status_code}"),
        )
    return body


async def login(email: str, password: str, device_fingerprint: Optional[str] = None):
    response = await _client.post(
        f"{AUTH_URL}/auth/login",
        params={
            "email": email,
            "password": password,
            **({"device_fingerprint": device_fingerprint} if device_fingerprint else {}),
        },
    )
    try:
        data = response.json()
    except Exception:
        data = {"detail": f"Auth service error {response.status_code}"}
    return _raise_if_error(response.status_code, data)


async def verify_otp(challenge_id: str, otp: str):
    response = await _client.post(
        f"{AUTH_URL}/auth/verify-otp",
        params={"challenge_id": challenge_id, "otp": otp},
    )
    try:
        data = response.json()
    except Exception:
        data = {"detail": f"Auth service error {response.status_code}"}
    return _raise_if_error(response.status_code, data)


async def revoke_refresh_token(refresh_token: str):
    response = await _client.post(
        f"{AUTH_URL}/auth/logout-by-refresh",
        params={"refresh_token": refresh_token},
    )
    try:
        data = response.json()
    except Exception:
        data = {"detail": f"Auth service error {response.status_code}"}
    return _raise_if_error(response.status_code, data)


async def logout(token: str):
    response = await _client.post(
        f"{AUTH_URL}/auth/logout",
        headers={"Authorization": f"Bearer {token}"},
    )
    try:
        data = response.json()
    except Exception:
        data = {"detail": f"Auth service error {response.status_code}"}
    return _raise_if_error(response.status_code, data)


async def refresh_token(refresh_token: str):
    response = await _client.post(
        f"{AUTH_URL}/auth/refresh",
        params={"refresh_token": refresh_token},
    )
    try:
        data = response.json()
    except Exception:
        data = {"detail": f"Auth service error {response.status_code}"}
    return _raise_if_error(response.status_code, data)


async def provision_employee(org_id: str, email: str, role_name: str, department_name: str):
    response = await _client.post(
        f"{AUTH_URL}/auth/provision",
        params={
            "org_id": org_id,
            "email": email,
            "role_name": role_name,
            "department_name": department_name,
        },
    )
    try:
        data = response.json()
    except Exception:
        data = {"detail": f"Auth service error {response.status_code}"}
    return _raise_if_error(response.status_code, data)


async def activate_account(activation_code: str, password: str):
    response = await _client.post(
        f"{AUTH_URL}/auth/activate",
        params={"activation_code": activation_code, "password": password},
    )
    try:
        data = response.json()
    except Exception:
        data = {"detail": f"Auth service error {response.status_code}"}
    return _raise_if_error(response.status_code, data)


async def register(email: str, password: str, role: str, department: str):
    response = await _client.post(
        f"{AUTH_URL}/auth/register",
        params={
            "email": email,
            "password": password,
            "role": role,
            "department": department,
        },
    )
    try:
        data = response.json()
    except Exception:
        data = {"detail": f"Auth service error {response.status_code}"}
    return _raise_if_error(response.status_code, data)


async def me(token: str):
    response = await _client.get(
        f"{AUTH_URL}/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    if response.status_code != 200:
        try:
            detail = response.json().get("detail", "Authentication failed")
        except Exception:
            detail = "Authentication failed"
        raise HTTPException(
            status_code=response.status_code,
            detail=detail,
        )
    return response.json()
