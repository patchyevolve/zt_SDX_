import os
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from jose import JWTError, jwt

_KEY_ID = "v1"


def _jwt_secret() -> str:
    val = os.environ.get("JWT_SECRET")
    if not val:
        raise RuntimeError("JWT_SECRET not configured")
    return val


def _jwt_secondary_secret() -> str | None:
    return os.environ.get("JWT_SECONDARY_SECRET") or None


def _jwt_algorithm() -> str:
    val = os.environ.get("JWT_ALGORITHM", "HS256")
    return val


def _jwt_expire_minutes() -> int:
    raw = os.environ.get("JWT_EXPIRE_MINUTES", "15")
    try:
        return int(raw)
    except ValueError:
        return 15


def _signing_key() -> tuple[str, str]:
    return (_jwt_secret(), _KEY_ID)


def _verify_keys() -> list[str]:
    keys = [_jwt_secret()]
    secondary = _jwt_secondary_secret()
    if secondary:
        keys.append(secondary)
    return keys


def create_access_token(data: dict) -> str:
    payload = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=_jwt_expire_minutes()
    )
    payload.update({"exp": expire})
    secret, kid = _signing_key()
    return jwt.encode(payload, secret, algorithm=_jwt_algorithm(), headers={"kid": kid})


def create_refresh_token(data: dict) -> str:
    payload = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(hours=8)
    payload.update({"exp": expire, "type": "refresh"})
    secret, kid = _signing_key()
    return jwt.encode(payload, secret, algorithm=_jwt_algorithm(), headers={"kid": kid})


def verify_access_token(token: str) -> dict:
    keys = _verify_keys()
    for secret in keys:
        try:
            payload = jwt.decode(token, secret, algorithms=[_jwt_algorithm()])
            return payload
        except JWTError:
            continue
    raise HTTPException(status_code=401, detail="Invalid or expired token")
