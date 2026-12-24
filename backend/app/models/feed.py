import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class ThreatFeed(Base):
    __tablename__ = "threat_feeds"

    __table_args__ = (
        CheckConstraint(
            "poll_interval_minutes > 0",
            name="ck_threat_feeds_poll_interval",
        ),
        UniqueConstraint("provider", name="uq_threat_feeds_provider"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )

    name: Mapped[str] = mapped_column(
        String(100), nullable=False
    )

    provider: Mapped[str] = mapped_column(
        String(50), nullable=False
    )

    enabled: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False
    )

    poll_interval_minutes: Mapped[int] = mapped_column(
        Integer, default=60, nullable=False
    )

    config: Mapped[dict | None] = mapped_column(
        JSON, nullable=True
    )

    last_run_at: Mapped[datetime | None] = mapped_column(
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


class FeedRun(Base):
    __tablename__ = "feed_runs"

    __table_args__ = (
        CheckConstraint(
            "status IN ('running', 'success', 'partial', 'failed')",
            name="ck_feed_runs_status",
        ),
        CheckConstraint(
            "fetched_count >= 0 AND inserted_count >= 0 "
            "AND updated_count >= 0 AND duplicate_count >= 0",
            name="ck_feed_runs_counts",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )

    feed_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("threat_feeds.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )

    status: Mapped[str] = mapped_column(
        String(20), default="running", nullable=False
    )

    fetched_count: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )

    inserted_count: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )

    updated_count: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )

    duplicate_count: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )

    error_message: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )

    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class IndicatorSource(Base):
    __tablename__ = "indicator_sources"

    __table_args__ = (
        CheckConstraint(
            "confidence IS NULL OR (confidence >= 0 AND confidence <= 100)",
            name="ck_indicator_sources_confidence",
        ),
        UniqueConstraint(
            "indicator_id",
            "feed_id",
            name="uq_indicator_sources_indicator_feed",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )

    indicator_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("indicators.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    feed_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("threat_feeds.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )

    feed_run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("feed_runs.id", ondelete="SET NULL"),
        nullable=True,
    )

    source_ref: Mapped[str | None] = mapped_column(
        String(255), nullable=True
    )

    first_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    last_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    confidence: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )

    raw_data: Mapped[dict | None] = mapped_column(
        JSON, nullable=True
    )

    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
