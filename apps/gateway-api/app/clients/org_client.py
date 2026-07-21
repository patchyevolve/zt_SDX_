from typing import Optional

from app.clients.config import AUTH_URL
from app.clients.http_client import get_client

_client = get_client("org", default_timeout=30.0)


async def create_org(
    name: str,
    domain: str,
    legal_name: Optional[str] = None,
    industry: Optional[str] = None,
    country: str = "IN",
    size: Optional[int] = None,
):
    params = {"name": name, "domain": domain, "country": country}
    if legal_name:
        params["legal_name"] = legal_name
    if industry:
        params["industry"] = industry
    if size:
        params["size"] = str(size)
    response = await _client.post(f"{AUTH_URL}/orgs/", params=params)
    return response.json(), response.status_code


async def list_orgs():
    response = await _client.get(f"{AUTH_URL}/orgs/")
    return response.json()


async def get_org(org_id: str):
    response = await _client.get(f"{AUTH_URL}/orgs/{org_id}")
    return response.json()


async def get_departments(org_id: str):
    response = await _client.get(f"{AUTH_URL}/orgs/{org_id}/departments")
    return response.json()


async def add_department(org_id: str, name: str):
    response = await _client.post(
        f"{AUTH_URL}/orgs/{org_id}/departments",
        params={"name": name},
    )
    return response.json()
