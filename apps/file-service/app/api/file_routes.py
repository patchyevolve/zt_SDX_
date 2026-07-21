import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional, cast

from fastapi import APIRouter, Depends, File as UploadFileType, HTTPException, UploadFile
from fastapi.responses import Response, StreamingResponse
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.db import get_db
from app.crypto.encryption import (
    decrypt, decrypt_chunked, decrypt_chunked_generator, decrypt_stream,
    encrypt, encrypt_stream,
    generate_dek, pack_dek_blob, pack_dek_blob_chunked, unpack_dek_blob,
    CHUNK_SIZE,
)
from app.services.file_service import (
    create_file,
    create_share,
    delete_file,
    get_file,
    get_share_by_token,
    list_files,
    update_risk,
    update_share_downloads,
)
from app.storage.minio_client import ensure_bucket, get_file_bytes, upload_file

router = APIRouter(prefix="/files", tags=["files"])


# ─── Upload ───────────────────────────────────────────────────────────────────

@router.post("/upload")
async def upload(
    owner_id: str,
    org_id: Optional[str] = None,
    sensitivity: str = "INTERNAL",
    file: UploadFile = UploadFileType(...),
    db: Session = Depends(get_db),
):
    content = await file.read()
    filename = file.filename or "unknown"
    content_type = file.content_type or "application/octet-stream"

    max_bytes = settings.MAX_UPLOAD_MB * 1024 * 1024
    if len(content) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"File too large. Maximum allowed size is {settings.MAX_UPLOAD_MB}MB.",
        )

    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in settings.ALLOWED_FILE_TYPES:
        raise HTTPException(
            status_code=415,
            detail=f"File type '{ext}' not allowed. Allowed: {', '.join(settings.ALLOWED_FILE_TYPES)}",
        )

    # SHA-256 of plaintext — stored for integrity verification on download
    sha256 = hashlib.sha256(content).hexdigest()

    # ── Encryption — auto-selects chunked mode for large files ───────────────
    dek = generate_dek()
    is_large = len(content) >= CHUNK_SIZE

    if is_large:
        # Chunked AES-256-GCM — handles GB-scale files without OOM
        ciphertext = encrypt_stream(content, dek)[0]
        dek_blob = pack_dek_blob_chunked(dek)
    else:
        # Standard AES-256-GCM — single pass for small files
        ct, nonce = encrypt(content, dek)
        ciphertext = ct
        dek_blob = pack_dek_blob(dek, nonce)
    # ─────────────────────────────────────────────────────────────────────────

    stored_name = f"{uuid.uuid4()}-{filename}.enc"

    ensure_bucket()
    upload_file(object_name=stored_name, content=ciphertext, content_type="application/octet-stream")

    saved = create_file(
        db=db,
        owner_id=owner_id,
        org_id=org_id,
        filename=filename,
        stored_name=stored_name,
        mime_type=content_type,
        size=len(content),  # original plaintext size
        sha256=sha256,
        status="SCANNING",
        dek_wrapped=dek_blob,
        sensitivity=sensitivity.upper(),
    )

    return {
        "id": str(saved.id),
        "filename": cast(str, saved.filename),
        "stored_name": cast(str, saved.stored_name),
        "mime_type": cast(str, saved.mime_type),
        "sha256": cast(str, saved.sha256),
        "status": cast(str, saved.status),
        "encrypted": True,
        "chunked": is_large,
    }


# ─── Risk patch (internal — called by worker) ─────────────────────────────────

@router.patch("/{file_id}/risk")
def patch_risk(
    file_id: str,
    risk_score: int,
    status: str,
    db: Session = Depends(get_db),
):
    file = update_risk(db=db, file_id=file_id, risk_score=risk_score, status=status)
    if file is None:
        raise HTTPException(status_code=404, detail="File not found")
    return {
        "id": str(file.id),
        "risk_score": cast(int, file.risk_score),
        "status": cast(str, file.status),
    }


# ─── List ─────────────────────────────────────────────────────────────────────

@router.get("/")
def get_files(
    owner_id: Optional[str] = None,
    org_id: Optional[str] = None,
    db: Session = Depends(get_db),
):
    files = list_files(db, owner_id=owner_id, org_id=org_id)
    return {
        "files": [
            {
                "id": str(f.id),
                "filename": cast(str, f.filename),
                "size": cast(int, f.size),
                "mime_type": cast(str, f.mime_type),
                "sensitivity": cast(str, f.sensitivity),
                "status": cast(str, f.status),
                "risk_score": cast(int, f.risk_score),
                "sha256": cast(str, f.sha256),
                "encrypted": bool(f.dek_wrapped),
                "created_at": cast(datetime, f.created_at).isoformat() if cast(Optional[datetime], f.created_at) else None,
            }
            for f in files
        ]
    }


# ─── Shares — MUST be before /{file_id} to avoid route conflict ───────────────

@router.post("/shares")
def create_share_endpoint(
    file_id: str,
    recipient_email: str,
    expiry_hours: int = 24,
    max_downloads: int = 1,
    device_lock: bool = False,
    watermark: bool = True,
    db: Session = Depends(get_db),
):
    file = get_file(db, file_id)
    if file is None:
        raise HTTPException(status_code=404, detail="File not found")

    if cast(str, file.status) == "QUARANTINED":
        raise HTTPException(
            status_code=403,
            detail="Cannot share a quarantined file. Wait for DLP scan to complete.",
        )

    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    expiry = datetime.now(timezone.utc) + timedelta(hours=expiry_hours)

    share = create_share(
        db=db,
        file_id=file_id,
        token_hash=token_hash,
        recipient=recipient_email,
        expiry=expiry,
        downloads_left=max_downloads,
        device_lock=device_lock,
        watermark=watermark,
    )

    return {
        "share_id": str(share.id),
        "share_token": token,
        "recipient": recipient_email,
        "expiry": expiry.isoformat(),
        "max_downloads": max_downloads,
        "device_lock": device_lock,
        "watermark": watermark,
    }


@router.get("/shares/list")
def list_shares_endpoint(
    owner_id: Optional[str] = None,
    db: Session = Depends(get_db),
):
    """List all share links, optionally filtered by owner_id via file ownership."""
    from app.models.share import Share as ShareModel
    from app.models.file import File as FileModel
    query = db.query(ShareModel)
    if owner_id:
        query = query.join(FileModel, ShareModel.file_id == FileModel.id).filter(
            FileModel.owner_id == owner_id
        )
    shares = query.order_by(ShareModel.created_at.desc()).all()
    return {
        "shares": [
            {
                "id": str(s.id),
                "file_id": str(s.file_id),
                "recipient": cast(str, s.recipient),
                "status": cast(str, s.status),
                "downloads_left": cast(int, s.downloads_left),
                "expiry": cast(datetime, s.expiry).isoformat() if cast(Optional[datetime], s.expiry) else None,
                "watermark": bool(s.watermark),
                "device_lock": bool(s.device_lock),
                "created_at": cast(datetime, s.created_at).isoformat() if cast(Optional[datetime], s.created_at) else None,
            }
            for s in shares
        ]
    }


@router.delete("/shares/{share_id}")
def revoke_share_endpoint(
    share_id: str,
    db: Session = Depends(get_db),
):
    """Revoke a share link by setting its status to REVOKED."""
    from app.models.share import Share as ShareModel

    share = db.query(ShareModel).filter(ShareModel.id == share_id).first()
    if share is None:
        raise HTTPException(status_code=404, detail="Share not found")
    if cast(str, share.status) == "REVOKED":
        raise HTTPException(status_code=409, detail="Share already revoked")

    setattr(share, "status", "REVOKED")
    db.commit()
    return {"message": "Share revoked", "share_id": share_id}


@router.get("/shares/{share_token}")
def download_via_share(
    share_token: str,
    db: Session = Depends(get_db),
):
    token_hash = hashlib.sha256(share_token.encode()).hexdigest()
    share = get_share_by_token(db, token_hash)

    if share is None:
        raise HTTPException(status_code=404, detail="Share not found")

    if cast(str, share.status) != "ACTIVE":
        raise HTTPException(status_code=403, detail=f"Share is {share.status}")

    share_expiry = cast(Optional[datetime], share.expiry)
    if share_expiry and share_expiry.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        setattr(share, "status", "EXPIRED")
        db.commit()
        raise HTTPException(status_code=403, detail="Share link has expired")

    if cast(int, share.downloads_left) <= 0:
        raise HTTPException(status_code=403, detail="Share download limit exhausted")

    file = get_file(db, str(share.file_id))
    if file is None:
        raise HTTPException(status_code=404, detail="File not found")

    if cast(str, file.status) == "QUARANTINED":
        raise HTTPException(status_code=403, detail="File is quarantined")

    update_share_downloads(db, str(share.id))

    # ── Decrypt and stream ────────────────────────────────────────────────────
    watermark_str: Optional[str] = (
        f"{share.recipient}|{str(share.id)}|{datetime.now(timezone.utc).isoformat()}"
        if bool(share.watermark)
        else None
    )

    headers = {
        "Content-Disposition": f'attachment; filename="{cast(str, file.filename)}"',
        "X-Watermark": watermark_str or "",
        "X-SHA256": cast(str, file.sha256),
    }
    media_type = cast(str, file.mime_type) or "application/octet-stream"

    dek_blob = cast(Optional[str], file.dek_wrapped)
    if dek_blob and unpack_dek_blob(dek_blob)[2]:
        ciphertext = get_file_bytes(cast(str, file.stored_name))
        _dek, _nonce, _ = unpack_dek_blob(dek_blob)
        return StreamingResponse(
            decrypt_chunked_generator(ciphertext, _dek),
            media_type=media_type,
            headers=headers,
        )

    plaintext = _decrypt_file(file)
    computed = hashlib.sha256(plaintext).hexdigest()
    if computed != cast(str, file.sha256):
        raise HTTPException(status_code=500, detail="INTEGRITY_FAILURE: file digest mismatch")

    return Response(
        content=plaintext,
        media_type=media_type,
        headers=headers,
    )


# ─── Internal content URL (for worker DLP scan) ───────────────────────────────

@router.get("/content/{stored_name}")
def get_file_content_url(stored_name: str, db: Session = Depends(get_db)):
    """
    Internal endpoint — worker fetches decrypted bytes for DLP scanning.
    Looks up file by stored_name, decrypts, returns raw bytes.
    """
    from app.models.file import File as FileModel
    file = db.query(FileModel).filter(FileModel.stored_name == stored_name).first()
    if file is None:
        raise HTTPException(status_code=404, detail="File not found")

    plaintext = _decrypt_file(file)
    return Response(content=plaintext, media_type="application/octet-stream")


# ─── Single file ops — MUST be after /shares and /content ─────────────────────

@router.get("/{file_id}")
def get_file_endpoint(file_id: str, db: Session = Depends(get_db)):
    file = get_file(db, file_id)
    if file is None:
        raise HTTPException(status_code=404, detail="File not found")
    return {
        "id": str(file.id),
        "filename": cast(str, file.filename),
        "stored_name": cast(str, file.stored_name),
        "size": cast(int, file.size),
        "mime_type": cast(str, file.mime_type),
        "sha256": cast(str, file.sha256),
        "sensitivity": cast(str, file.sensitivity),
        "status": cast(str, file.status),
        "risk_score": cast(int, file.risk_score),
        "encrypted": bool(file.dek_wrapped),
        "created_at": cast(datetime, file.created_at).isoformat() if cast(Optional[datetime], file.created_at) else None,
    }


@router.get("/{file_id}/download")
def download_file(
    file_id: str,
    user_id: str,
    org_id: Optional[str] = None,
    db: Session = Depends(get_db),
):
    file = get_file(db, file_id)
    if file is None:
        raise HTTPException(status_code=404, detail="File not found")

    # Organization-wide exchange: allow if owner OR same organization
    is_owner = str(file.owner_id) == user_id
    is_same_org = org_id and str(file.org_id) == org_id
    
    if not (is_owner or is_same_org):
        raise HTTPException(status_code=403, detail="Access denied. This file belongs to another organization.")

    if cast(str, file.status) == "QUARANTINED":
        raise HTTPException(
            status_code=403,
            detail="File is quarantined pending DLP scan. Try again shortly.",
        )

    # ── Decrypt and stream ────────────────────────────────────────────────────
    headers = {
        "Content-Disposition": f'attachment; filename="{cast(str, file.filename)}"',
        "X-Watermark": f"{user_id}|{file_id}|{datetime.now(timezone.utc).isoformat()}",
        "X-SHA256": cast(str, file.sha256),
    }
    media_type = cast(str, file.mime_type) or "application/octet-stream"

    dek_blob = cast(Optional[str], file.dek_wrapped)
    if dek_blob and unpack_dek_blob(dek_blob)[2]:
        ciphertext = get_file_bytes(cast(str, file.stored_name))
        _dek, _nonce, _ = unpack_dek_blob(dek_blob)
        return StreamingResponse(
            decrypt_chunked_generator(ciphertext, _dek),
            media_type=media_type,
            headers=headers,
        )

    plaintext = _decrypt_file(file)
    computed = hashlib.sha256(plaintext).hexdigest()
    if computed != cast(str, file.sha256):
        raise HTTPException(status_code=500, detail="INTEGRITY_FAILURE: file digest mismatch")

    return Response(
        content=plaintext,
        media_type=media_type,
        headers=headers,
    )


@router.delete("/{file_id}")
def delete_file_endpoint(file_id: str, db: Session = Depends(get_db)):
    file = delete_file(db, file_id)
    if file is None:
        raise HTTPException(status_code=404, detail="File not found")
    return {"id": str(file.id), "message": "File deleted"}


# ─── Internal helper ──────────────────────────────────────────────────────────

def _decrypt_file(file) -> bytes:
    """Fetch ciphertext from MinIO and decrypt with stored DEK (standard or chunked)."""
    dek_blob = cast(Optional[str], file.dek_wrapped)
    if not dek_blob:
        # Legacy file without encryption — return raw bytes
        return get_file_bytes(cast(str, file.stored_name))

    ciphertext = get_file_bytes(cast(str, file.stored_name))
    dek, nonce, is_chunked = unpack_dek_blob(dek_blob)

    try:
        if is_chunked:
            return decrypt_chunked(ciphertext, dek)
        else:
            return decrypt(ciphertext, dek, nonce)
    except Exception:
        raise HTTPException(status_code=500, detail="DECRYPTION_FAILURE: file could not be decrypted")
