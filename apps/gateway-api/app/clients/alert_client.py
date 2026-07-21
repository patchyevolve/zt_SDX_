from app.clients.config import ALERT_URL
from app.clients.http_client import get_client

_client = get_client("alert", default_timeout=10.0)


async def list_alerts(limit: int = 100, offset: int = 0):
    response = await _client.get(
        f"{ALERT_URL}/alerts/",
        params={"limit": limit, "offset": offset},
    )
    return response.json()
