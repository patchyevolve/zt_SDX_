import requests

RISK_URL = "http://risk-service:8000"


def score_file_event(
    user_id: str,
    file_id: str,
    event: str = "FILE_UPLOAD",
    sensitivity: str = "INTERNAL",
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
