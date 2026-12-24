
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class FeedIOC:
    """Standardized IOC received from a threat intelligence feed."""

    value: str
    type: str
    source: str
    source_ref: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    confidence: int = 0
    raw_data: dict[str, Any] = field(default_factory=dict)


class BaseFeed(ABC):
    """Common interface for all threat intelligence feeds."""

    name: str

    @abstractmethod
    def fetch(self) -> list[FeedIOC]:
        """Fetch and return normalized IOCs from the feed."""
        raise NotImplementedError
