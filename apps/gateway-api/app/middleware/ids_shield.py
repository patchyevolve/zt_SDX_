"""
IDS Shield Middleware — calls the IDS service before every request.

Decisions:
  ALLOW   → pass through (no action)
  LOG     → pass through but log the event
  ALERT   → pass through, log, and fire an alert
  BLOCK   → return 403 immediately, request never reaches routes

When the IDS service is unreachable, a local signature-based fallback
applies (degraded mode) instead of allowing all traffic.
"""

import logging
import re

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

logger = logging.getLogger(__name__)

IDS_URL = "http://ids-service:8000"

BYPASS_PATHS = {"/", "/health", "/docs", "/openapi.json", "/redoc"}

LOCAL_SIGNATURES = [
    (re.compile(r"UNION\s+SELECT|DROP\s+TABLE|INSERT\s+INTO|--|OR\s+1=1|benchmark\(", re.IGNORECASE), "SQL_INJECTION"),
    (re.compile(r"<script|javascript:|onerror=|onload=", re.IGNORECASE), "XSS_ATTACK"),
    (re.compile(r"\.\./|\.\.\\|/etc/passwd|/windows/system32", re.IGNORECASE), "PATH_TRAVERSAL"),
    (re.compile(r";\s*(cat|ls|pwd|whoami|sh|bash|curl|wget|nc|netcat)", re.IGNORECASE), "CMD_INJECTION"),
    (re.compile(r"\.env|\.git|\.dockerconfigjson|\.aws/credentials", re.IGNORECASE), "SENSITIVE_FILE_ACCESS"),
]


def _local_signature_scan(request: Request) -> str | None:
    """Scan request method/path/UA against local signatures. Returns rule name or None."""
    input_str = f"{request.method} {request.url.path} {request.headers.get('user-agent', '')}"
    for pattern, name in LOCAL_SIGNATURES:
        if pattern.search(input_str):
            return name
    return None


class IDSShieldMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if request.url.path in BYPASS_PATHS:
            return await call_next(request)

        decision = await self._inspect(request)

        if decision == "BLOCK":
            logger.warning(f"IDS BLOCK: {request.client.host} → {request.method} {request.url.path}")
            return JSONResponse(
                status_code=403,
                content={
                    "detail": "Request blocked by intrusion detection system.",
                    "code": "IDS_BLOCK",
                },
            )

        if decision == "ALERT":
            logger.warning(f"IDS ALERT: {request.client.host} → {request.method} {request.url.path}")
        elif decision == "LOG":
            logger.info(f"IDS LOG: {request.client.host} → {request.method} {request.url.path}")

        return await call_next(request)

    async def _inspect(self, request: Request) -> str:
        client_ip = request.client.host if request.client else "unknown"
        ua = request.headers.get("user-agent", "")

        try:
            async with httpx.AsyncClient(timeout=0.5) as client:
                response = await client.post(
                    f"{IDS_URL}/ids/inspect",
                    json={
                        "source_ip": client_ip,
                        "destination_ip": "gateway",
                        "method": request.method,
                        "path": request.url.path,
                        "user_agent": ua,
                        "payload_size": int(request.headers.get("content-length", 0) or 0),
                        "port_dst": 8000,
                        "protocol": 6,
                        "request_rate_hz": 1.0,
                    },
                )

            if response.status_code == 200:
                data = response.json()
                return data.get("decision", "ALLOW")

        except Exception:
            pass

        rule = _local_signature_scan(request)
        if rule:
            logger.warning(f"IDS degraded — local signature matched: {rule}")
            return "BLOCK"

        logger.debug(f"IDS unavailable — passing request in degraded mode")
        return "ALLOW"
