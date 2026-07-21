from datetime import datetime, timedelta, timezone
from typing import Optional, cast

from sqlalchemy.orm import Session

from app.models.file import File
from app.models.share import Share
from app.storage.minio_client import remove_file


VALID_TRANSITIONS = {
    frozenset({"SCANNING", "ACTIVE"}),
    frozenset({"SCANNING", "QUARANTINED"}),
    frozenset({"ACTIVE", "QUARANTINED"}),
    frozenset({"QUARANTINED", "ACTIVE"}),
}


def _valid_transition(from_status: str, to_status: str) -> bool:
    if from_status == to_status:
        return True
    return frozenset({from_status, to_status}) in VALID_TRANSITIONS


def create_file(
    db: Session,
    owner_id: str,
    org_id: Optional[str],
    filename: str,
    stored_name: str,
    mime_type: str,
    size: int,
    sha256: str,
    sensitivity: str = "INTERNAL",
    status: str = "SCANNING",
    dek_wrapped: Optional[str] = None,
):
    file = File(
        owner_id=owner_id,
        org_id=org_id,
        filename=filename,
        stored_name=stored_name,
        mime_type=mime_type,
        size=size,
        sha256=sha256,
        sensitivity=sensitivity,
        status=status,
        risk_score=0,
        dek_wrapped=dek_wrapped,
    )
    db.add(file)
    db.commit()
    db.refresh(file)
    return file


def get_file(db: Session, file_id: str):
    return db.query(File).filter(File.id == file_id).first()


def list_files(db: Session, owner_id: Optional[str] = None, org_id: Optional[str] = None):
    query = db.query(File)
    if owner_id:
        query = query.filter(File.owner_id == owner_id)
    if org_id:
        query = query.filter(File.org_id == org_id)
    return query.order_by(File.created_at.desc()).all()


def delete_file(db: Session, file_id: str):
    file = get_file(db, file_id)
    if file is None:
        return None
    stored_name = cast(str, file.stored_name)
    remove_file(stored_name)
    db.delete(file)
    db.commit()
    return file


def update_risk(db: Session, file_id: str, risk_score: int, status: str):
    file = get_file(db, file_id)
    if file is None:
        return None
    current_status = cast(str, file.status)
    if not _valid_transition(current_status, status):
        raise ValueError(
            f"Invalid status transition: {current_status} -> {status}"
        )
    setattr(file, "risk_score", risk_score)
    setattr(file, "status", status)
    db.commit()
    db.refresh(file)
    return file


def sweep_stuck_files(db: Session, max_age_minutes: int = 30):
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=max_age_minutes)
    stuck = (
        db.query(File)
        .filter(File.status == "SCANNING")
        .filter(File.created_at < cutoff)
        .all()
    )
    count = 0
    for f in stuck:
        setattr(f, "status", "ERROR")
        count += 1
    if count:
        db.commit()
    return count


def create_share(
    db: Session,
    file_id: str,
    token_hash: str,
    recipient: str,
    expiry: datetime,
    downloads_left: int = 1,
    device_lock: bool = False,
    watermark: bool = True,
):
    share = Share(
        file_id=file_id,
        token_hash=token_hash,
        recipient=recipient,
        expiry=expiry,
        downloads_left=downloads_left,
        device_lock=device_lock,
        watermark=watermark,
        status="ACTIVE",
    )
    db.add(share)
    db.commit()
    db.refresh(share)
    return share


def get_share_by_token(db: Session, token_hash: str):
    return db.query(Share).filter(Share.token_hash == token_hash).first()


def update_share_downloads(db: Session, share_id: str):
    share = db.query(Share).filter(Share.id == share_id).first()
    if share:
        current = cast(int, share.downloads_left) or 0
        setattr(share, "downloads_left", current - 1)
        if current - 1 <= 0:
            setattr(share, "status", "EXHAUSTED")
        db.commit()
        db.refresh(share)
    return share
