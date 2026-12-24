from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


IndicatorType = Literal[
    "ip",
    "domain",
    "url",
    "hash_md5",
    "hash_sha1",
    "hash_sha256",
    "email",
    "cve",
]

TLPLevel = Literal["clear", "green", "amber", "red"]

IndicatorStatus = Literal[
    "active",
    "expired",
    "whitelisted",
    "under_review",
]


class IndicatorCreate(BaseModel):
    value: str = Field(min_length=1, max_length=2048)
    type: IndicatorType
    severity_score: int = Field(default=0, ge=0, le=100)
    confidence: int = Field(default=0, ge=0, le=100)
    tlp: TLPLevel = "clear"
    tags: list[str] = Field(default_factory=list)
    attack_techniques: list[str] = Field(default_factory=list)
    analyst_notes: str | None = None
    status: IndicatorStatus = "active"
    first_seen: datetime | None = None
    last_seen: datetime | None = None


class IndicatorUpdate(BaseModel):
    value: str | None = Field(default=None, min_length=1, max_length=2048)
    type: IndicatorType | None = None
    severity_score: int | None = Field(default=None, ge=0, le=100)
    confidence: int | None = Field(default=None, ge=0, le=100)
    tlp: TLPLevel | None = None
    tags: list[str] | None = None
    attack_techniques: list[str] | None = None
    analyst_notes: str | None = None
    status: IndicatorStatus | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None


class IndicatorResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    value: str
    type: IndicatorType
    severity_score: int
    confidence: int
    tlp: TLPLevel
    tags: list[str]
    attack_techniques: list[str]
    analyst_notes: str | None
    status: IndicatorStatus
    first_seen: datetime | None
    last_seen: datetime | None
    created_at: datetime
    updated_at: datetime