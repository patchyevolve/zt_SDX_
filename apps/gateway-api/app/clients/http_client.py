import httpx

from app.clients.config import settings

_shared_clients: dict[str, httpx.AsyncClient] = {}

_DEFAULT_LIMITS = httpx.Limits(
    max_connections=100,
    max_keepalive_connections=20,
    keepalive_expiry=30.0,
)


def get_client(
    name: str,
    default_timeout: float = 30.0,
    limits: httpx.Limits = _DEFAULT_LIMITS,
) -> httpx.AsyncClient:
    if name not in _shared_clients:
        _shared_clients[name] = httpx.AsyncClient(
            timeout=httpx.Timeout(default_timeout),
            limits=limits,
        )
    return _shared_clients[name]


async def shutdown():
    for client in _shared_clients.values():
        await client.aclose()
    _shared_clients.clear()
