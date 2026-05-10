import uuid

from sqlalchemy import BigInteger, Column, DateTime, Integer, String
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func

from app.core.base import Base


class File(Base):
    __tablename__ = "files"

    id = Column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    owner_id = Column(
        UUID(as_uuid=True),
        nullable=False,
    )

    org_id = Column(
        UUID(as_uuid=True),
    )

    filename = Column(
        String,
        nullable=False,
    )

    stored_name = Column(
        String,
        nullable=False,
    )

    mime_type = Column(
        String(128),
    )

    size = Column(
        BigInteger,
    )

    sha256 = Column(
        String,
        nullable=False,
    )

    # Envelope encryption — stores base64(nonce + DEK)
    # In production this would be RSA-OAEP(KEK_pub, DEK)
    dek_wrapped = Column(
        String,
    )

    sensitivity = Column(
        String(32),
        default="INTERNAL",
    )

    status = Column(
        String(32),
        default="ACTIVE",
    )

    risk_score = Column(
        Integer,
        default=0,
    )

    created_at = Column(
        DateTime,
        server_default=func.now(),
    )