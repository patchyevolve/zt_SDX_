from typing import Optional

from fastapi import HTTPException
from fastapi.responses import Response

from app.clients.config import FILE_URL
from app.clients.http_client import get_client

_client = get_client("file", default_timeout=30.0)

UPLOAD_DOWNLOAD_TIMEOUT = 3600.0


async def upload(owner_id: str, org_id: str, filename: str, content: bytes, content_type: str, sensitivity: str = "INTERNAL"):
    response = await _client.post(
        f"{FILE_URL}/files/upload",
        params={"owner_id": owner_id, "org_id": org_id, "sensitivity": sensitivity},
        files={"file": (filename, content, content_type)},
        timeout=UPLOAD_DOWNLOAD_TIMEOUT,
    )
    if response.status_code >= 400:
        try:
            detail = response.json().get("detail", f"Upload error {response.status_code}")
        except Exception:
            detail = f"Upload error {response.status_code}"
        raise HTTPException(status_code=response.status_code, detail=detail)
    return response.json()


async def list_files(owner_id: Optional[str] = None, org_id: Optional[str] = None):
    params = {}
    if owner_id:
        params["owner_id"] = owner_id
    if org_id:
        params["org_id"] = org_id
    response = await _client.get(f"{FILE_URL}/files/", params=params)
    return response.json()


async def get_file(file_id: str):
    response = await _client.get(f"{FILE_URL}/files/{file_id}")
    if response.status_code >= 400:
        try:
            detail = response.json().get("detail", f"File error {response.status_code}")
        except Exception:
            detail = f"File error {response.status_code}"
        raise HTTPException(status_code=response.status_code, detail=detail)
    return response.json()


async def download_file(file_id: str, user_id: str, org_id: Optional[str] = None) -> Response | dict:
    response = await _client.get(
        f"{FILE_URL}/files/{file_id}/download",
        params={"user_id": user_id, "org_id": org_id},
        timeout=UPLOAD_DOWNLOAD_TIMEOUT,
    )
    if response.status_code != 200:
        try:
            detail = response.json().get("detail", f"Download error {response.status_code}")
        except Exception:
            detail = f"Download error {response.status_code}"
        return {"detail": detail, "status_code": response.status_code}

    return Response(
        content=response.content,
        media_type=response.headers.get("content-type", "application/octet-stream"),
        headers={
            "Content-Disposition": response.headers.get("content-disposition", ""),
            "X-Watermark": response.headers.get("x-watermark", ""),
            "X-SHA256": response.headers.get("x-sha256", ""),
        },
    )


async def create_share(
    file_id: str,
    recipient_email: str,
    expiry_hours: int = 24,
    max_downloads: int = 1,
    device_lock: bool = False,
    watermark: bool = True,
):
    response = await _client.post(
        f"{FILE_URL}/files/shares",
        params={
            "file_id": file_id,
            "recipient_email": recipient_email,
            "expiry_hours": expiry_hours,
            "max_downloads": max_downloads,
            "device_lock": device_lock,
            "watermark": watermark,
        },
    )
    try:
        return response.json()
    except Exception:
        return {"detail": f"File service error ({response.status_code})", "status_code": response.status_code}


async def download_via_share(share_token: str):
    response = await _client.get(
        f"{FILE_URL}/files/shares/{share_token}",
        timeout=60.0,
    )
    if response.status_code != 200:
        try:
            detail = response.json().get("detail", f"Share error {response.status_code}")
        except Exception:
            detail = f"Share error {response.status_code}"
        return {"detail": detail, "status_code": response.status_code}

    return Response(
        content=response.content,
        media_type=response.headers.get("content-type", "application/octet-stream"),
        headers={
            "Content-Disposition": response.headers.get("content-disposition", ""),
            "X-Watermark": response.headers.get("x-watermark", ""),
            "X-SHA256": response.headers.get("x-sha256", ""),
        },
    )


async def delete_file(file_id: str):
    response = await _client.delete(f"{FILE_URL}/files/{file_id}")
    return response.json()


async def revoke_share(share_id: str):
    response = await _client.delete(f"{FILE_URL}/files/shares/{share_id}")
    return response.json()
