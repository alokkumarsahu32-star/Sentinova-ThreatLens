from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ThreatFeedResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    provider: str
    enabled: bool
    poll_interval_minutes: int
    last_run_at: datetime | None
    created_at: datetime
    updated_at: datetime


class FeedRunResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    feed_id: UUID
    status: str
    fetched_count: int
    inserted_count: int
    updated_count: int
    duplicate_count: int
    error_message: str | None
    started_at: datetime
    completed_at: datetime | None

class IndicatorSourceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    indicator_id: UUID
    feed_id: UUID
    feed_run_id: UUID | None
    feed_name: str
    feed_provider: str
    source_ref: str | None
    first_seen: datetime | None
    last_seen: datetime | None
    confidence: int | None
    observed_at: datetime
    feed_run_status: str | None
    feed_run_started_at: datetime | None
    feed_run_completed_at: datetime | None
