import requests

RISK_URL = "http://risk-service:8000"


def score_file_event(
    user_id: str,
    file_id: str,
    event: str = "FILE_UPLOAD",
    sensitivity: str = "INTERNAL",
    ip: str | None = None,
    device_id: str | None = None,
    device_trust: float | None = None,
    geo_distance_km: float | None = None,
    is_vpn: bool = False,
    is_tor: bool = False,
    is_vm: bool = False,
    is_rooted: bool = False,
    is_new_fingerprint: bool = False,
) -> dict:
    """
    Send a file telemetry event to the ML risk service.
    Returns risk_score, recommended_action, fired_rules.
    Falls back to low-risk defaults if service is unavailable.
    """
    payload = {
        "event": event,
        "user_id": user_id,
        "sensitivity": sensitivity,
        "ip": ip,
        "device_id": device_id,
        "device_trust": device_trust,
        "geo_distance_km": geo_distance_km,
        "is_vpn": is_vpn,
        "is_tor": is_tor,
        "is_vm": is_vm,
        "is_rooted": is_rooted,
        "is_new_fingerprint": is_new_fingerprint,
    }

    try:
        response = requests.post(
            f"{RISK_URL}/risk/score",
            json=payload,
            timeout=2,
        )
        return response.json()
    except Exception:
        return {
            "risk_score": 10,
            "level": "LOW",
            "recommended_action": "ALLOW",
            "rule_score": 10,
            "ml_score": 10,
            "fired_rules": [],
        }
