from typing import Optional

import httpx

from app.clients.config import RISK_URL


async def score_event(
    user_id: str,
    event: str,
    ip: Optional[str] = "gateway",
    sensitivity: Optional[str] = None,
    device_id: Optional[str] = None,
    device_trust: Optional[float] = None,
    geo_distance_km: Optional[float] = None,
    is_new_fingerprint: bool = False,
    is_vpn: bool = False,
    is_tor: bool = False,
    token: Optional[str] = None,
) -> dict:
    """
    Send a telemetry event to the ML risk service and get a score back.
    Returns: risk_score, level, recommended_action, rule_score, ml_score, fired_rules
    Falls back to low-risk defaults if service is unavailable.
    """
    payload = {
        "event": event,
        "user_id": user_id,
        "ip": ip,
    }
    if sensitivity:
        payload["sensitivity"] = sensitivity
    if device_id:
        payload["device_id"] = device_id
    if device_trust is not None:
        payload["device_trust"] = device_trust
    if geo_distance_km is not None:
        payload["geo_distance_km"] = geo_distance_km
    if is_new_fingerprint:
        payload["is_new_fingerprint"] = True
    if is_vpn:
        payload["is_vpn"] = True
    if is_tor:
        payload["is_tor"] = True

    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            response = await client.post(
                f"{RISK_URL}/risk/score",
                json=payload,
                headers=headers,
            )
        return response.json()
    except Exception:
        # Risk service unavailable — fail open with low risk
        return {
            "risk_score": 10,
            "level": "LOW",
            "recommended_action": "ALLOW",
            "rule_score": 10,
            "ml_score": 10,
            "fired_rules": [],
        }


async def get_user_risk(user_id: str, token: Optional[str] = None) -> dict:
    """Fetch the current risk profile for a user from the risk service."""
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            response = await client.get(
                f"{RISK_URL}/risk/user/{user_id}/profile",
                headers=headers,
            )
        return response.json()
    except Exception:
        return {"risk_score": 0, "risk_level": "LOW", "recommended_action": "ALLOW"}
