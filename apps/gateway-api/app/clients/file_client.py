from typing import Optional

import httpx
from fastapi.responses import Response

from app.clients.config import FILE_URL

# Large file uploads need a longer timeout (10GB at ~100MB/s = ~100s, add buffer)
UPLOAD_TIMEOUT = 3600.0  # 1 hour max for very large files


async def upload(owner_id: str, org_id: str, filename: str, content: bytes, content_type: str, sensitivity: str = "INTERNAL"):
    async with httpx.AsyncClient(timeout=UPLOAD_TIMEOUT) as client:
        response = await client.post(
            f"{FILE_URL}/files/upload",
            params={"owner_id": owner_id, "org_id": org_id, "sensitivity": sensitivity},
            files={"file": (filename, content, content_type)},
        )
    if response.status_code >= 400:
        try:
            detail = response.json().get("detail", f"Upload error {response.status_code}")
        except Exception:
            detail = f"Upload error {response.status_code}"
        from fastapi import HTTPException
        raise HTTPException(status_code=response.status_code, detail=detail)
    return response.json()


async def list_files(owner_id: Optional[str] = None, org_id: Optional[str] = None):
    async with httpx.AsyncClient() as client:
        params = {}
        if owner_id:
            params["owner_id"] = owner_id
        if org_id:
            params["org_id"] = org_id
        response = await client.get(f"{FILE_URL}/files/", params=params)
    return response.json()


async def get_file(file_id: str):
    async with httpx.AsyncClient() as client:
        response = await client.get(f"{FILE_URL}/files/{file_id}")
    if response.status_code >= 400:
        from fastapi import HTTPException
        raise HTTPException(
            status_code=response.status_code,
            detail=response.json().get("detail", f"File error {response.status_code}"),
        )
    return response.json()


async def download_file(file_id: str, user_id: str, org_id: Optional[str] = None):
    """Download and decrypt file — returns a FastAPI Response to stream to client."""
    async with httpx.AsyncClient(timeout=3600.0) as client:  # 1hr for large files
        response = await client.get(
            f"{FILE_URL}/files/{file_id}/download",
            params={"user_id": user_id, "org_id": org_id},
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
    async with httpx.AsyncClient() as client:
        response = await client.post(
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
    """Download via share token — returns a FastAPI Response to stream to client."""
    async with httpx.AsyncClient(timeout=60.0) as client:
        response = await client.get(f"{FILE_URL}/files/shares/{share_token}")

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
    async with httpx.AsyncClient() as client:
        response = await client.delete(f"{FILE_URL}/files/{file_id}")
    return response.json()
