
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Enum,
    Integer,
    JSON,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class Indicator(Base):
    __tablename__ = "indicators"

    __table_args__ = (
        CheckConstraint(
            "severity_score >= 0 AND severity_score <= 100",
            name="ck_indicators_severity_score",
        ),
        CheckConstraint(
            "confidence >= 0 AND confidence <= 100",
            name="ck_indicators_confidence",
        ),
        UniqueConstraint(
            "type",
            "value",
            name="uq_indicators_type_value",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    value: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        index=True,
    )

    type: Mapped[str] = mapped_column(
        Enum(
            "ip", "domain", "url",
            "hash_md5", "hash_sha1", "hash_sha256",
            "email", "cve",
            name="indicator_type",
        ),
        nullable=False,
    )

    severity_score: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )

    confidence: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )

    tlp: Mapped[str] = mapped_column(
        Enum("clear", "green", "amber", "red", name="tlp_level"),
        default="clear",
        nullable=False,
    )
    tags: Mapped[list] = mapped_column(
        JSON,
        default=list,
        nullable=False,
    )

    attack_techniques: Mapped[list] = mapped_column(
        JSON,
        default=list,
        nullable=False,
    )

    analyst_notes: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    status: Mapped[str] = mapped_column(
        Enum(
            "active", "expired", "whitelisted", "under_review",
            name="indicator_status",
        ),
        default="active",
        nullable=False,
    )

    first_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    last_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
