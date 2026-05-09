"""
IDS Shield Middleware — calls the IDS service before every request.

Decisions:
  ALLOW   → pass through (no action)
  LOG     → pass through but log the event
  ALERT   → pass through, log, and fire an alert
  BLOCK   → return 403 immediately, request never reaches routes

The IDS service is called with a 500ms timeout and fails open —
if the IDS is down, all requests pass through normally.
"""

import logging
import time

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

logger = logging.getLogger(__name__)

IDS_URL = "http://ids-service:8000"

# Paths that bypass IDS inspection (health checks, static assets)
BYPASS_PATHS = {"/", "/health", "/docs", "/openapi.json", "/redoc"}

# IPs that are always trusted (internal Docker network)
TRUSTED_PREFIXES = ("172.", "10.", "127.")


class IDSShieldMiddleware(BaseHTTPMiddleware):
    """
    Middleware that inspects every incoming request through the CNNFOLE IDS.
    Blocks requests classified as CRITICAL threats.
    """

    async def dispatch(self, request: Request, call_next):
        # Skip inspection for health/docs endpoints
        if request.url.path in BYPASS_PATHS:
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"

        # Skip inspection for internal Docker traffic
        if any(client_ip.startswith(p) for p in TRUSTED_PREFIXES):
            return await call_next(request)

        # Call IDS service
        decision = await self._inspect(request, client_ip)

        if decision == "BLOCK":
            logger.warning(f"IDS BLOCK: {client_ip} → {request.method} {request.url.path}")
            return JSONResponse(
                status_code=403,
                content={
                    "detail": "Request blocked by intrusion detection system.",
                    "code": "IDS_BLOCK",
                },
            )

        if decision == "ALERT":
            logger.warning(f"IDS ALERT: {client_ip} → {request.method} {request.url.path}")

        elif decision == "LOG":
            logger.info(f"IDS LOG: {client_ip} → {request.method} {request.url.path}")

        return await call_next(request)

    async def _inspect(self, request: Request, client_ip: str) -> str:
        """Call IDS service. Returns decision string. Fails open on error."""
        try:
            payload = {
                "source_ip": client_ip,
                "destination_ip": "gateway",
                "method": request.method,
                "path": request.url.path,
                "user_agent": request.headers.get("user-agent", ""),
                "payload_size": int(request.headers.get("content-length", 0) or 0),
                "port_dst": 8000,
                "protocol": 6,
                # Rough request rate — IDS will track per-IP over time
                "request_rate_hz": 1.0,
            }

            async with httpx.AsyncClient(timeout=0.5) as client:
                response = await client.post(f"{IDS_URL}/ids/inspect", json=payload)

            if response.status_code == 200:
                data = response.json()
                return data.get("decision", "ALLOW")

        except Exception as e:
            # IDS unavailable — fail open, don't block legitimate traffic
            logger.debug(f"IDS unavailable: {e}")

        return "ALLOW"
