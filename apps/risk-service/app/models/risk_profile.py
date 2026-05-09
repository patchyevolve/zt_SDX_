from datetime import datetime

from sqlalchemy import String, Float, Integer, DateTime
from sqlalchemy.sql import func
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.core.enums import RiskLevel, RecommendedAction


class RiskProfile(Base):
    __tablename__ = "risk_profiles"

    user_id: Mapped[str] = mapped_column(
        String,
        primary_key=True,
        index=True,
    )

    risk_score: Mapped[float] = mapped_column(
        Float,
        default=0.0,
    )

    risk_level: Mapped[str] = mapped_column(
        String,
        default=RiskLevel.LOW.value,
    )

    recommended_action: Mapped[str] = mapped_column(
        String,
        default=RecommendedAction.ALLOW.value,
    )

    score_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )

    updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        onupdate=func.now(),
        nullable=True,
    )