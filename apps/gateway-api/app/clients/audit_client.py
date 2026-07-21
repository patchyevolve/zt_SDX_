from app.clients.config import AUDIT_URL
from app.clients.http_client import get_client

_client = get_client("audit", default_timeout=10.0)


async def log(actor: str, action: str, resource: str, ip: str, result: str):
    response = await _client.post(
        f"{AUDIT_URL}/audit/log",
        params={
            "actor": actor,
            "action": action,
            "resource": resource,
            "ip": ip,
            "result": result,
        },
    )
    return response.json()


async def list_events(limit: int = 100, offset: int = 0, actor_ids: list[str] | None = None, action: str | None = None, search: str | None = None):
    params: dict[str, str | int] = {"limit": limit, "offset": offset}
    if actor_ids:
        params["actors"] = ",".join(actor_ids)
    if action:
        params["action"] = action
    if search:
        params["search"] = search
    response = await _client.get(
        f"{AUDIT_URL}/audit/logs",
        params=params,
    )
    return response.json()


async def verify_chain():
    response = await _client.get(f"{AUDIT_URL}/audit/verify")
    return response.json()
