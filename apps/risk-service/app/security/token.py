import os

from fastapi import HTTPException
from jose import JWTError, jwt


def _jwt_secret() -> str:
    val = os.environ.get("JWT_SECRET")
    if not val:
        raise RuntimeError("JWT_SECRET not configured")
    return val


def _jwt_secondary_secret() -> str | None:
    return os.environ.get("JWT_SECONDARY_SECRET") or None


def _jwt_algorithm() -> str:
    return os.environ.get("JWT_ALGORITHM", "HS256")


def verify_access_token(token: str) -> dict:
    keys = [_jwt_secret()]
    secondary = _jwt_secondary_secret()
    if secondary:
        keys.append(secondary)

    for secret in keys:
        try:
            payload = jwt.decode(
                token,
                secret,
                algorithms=[_jwt_algorithm()],
            )
            return payload
        except JWTError:
            continue
    raise HTTPException(status_code=401, detail="Invalid or expired token")
