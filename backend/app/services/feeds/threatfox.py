
import os
from datetime import datetime, timezone
from typing import Any

import httpx

from app.services.feeds.base import BaseFeed, FeedIOC


class ThreatFoxFeed(BaseFeed):
    name = "ThreatFox"

    API_URL = "https://threatfox-api.abuse.ch/api/v1/"
    TIMEOUT = 30.0
    DAYS = 3

    TYPE_MAP = {
        "domain": "domain",
        "url": "url",
        "md5_hash": "hash_md5",
        "sha1_hash": "hash_sha1",
        "sha256_hash": "hash_sha256",
    }

    def __init__(self, api_key: str | None = None):
        self.api_key = api_key or os.getenv("THREATFOX_API_KEY")

        if not self.api_key:
            raise RuntimeError(
                "THREATFOX_API_KEY is not configured"
            )

    def fetch(self) -> list[FeedIOC]:
        headers = {
            "Auth-Key": self.api_key,
            "Accept": "application/json",
        }

        payload = {
            "query": "get_iocs",
            "days": self.DAYS,
        }

        with httpx.Client(
            timeout=self.TIMEOUT,
            follow_redirects=True,
        ) as client:
            response = client.post(
                self.API_URL,
                headers=headers,
                json=payload,
            )
            response.raise_for_status()
            result = response.json()

        return self._normalize_response(result)

    def _parse_date(self, value: str | None) -> datetime | None:
        if not value:
            return None

        try:
            parsed = datetime.strptime(
                value,
                "%Y-%m-%d %H:%M:%S UTC",
            )
            return parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            return None

    def _normalize_response(
        self,
        payload: dict[str, Any],
    ) -> list[FeedIOC]:
        normalized: list[FeedIOC] = []

        if payload.get("query_status") != "ok":
            return normalized

        for item in payload.get("data", []):
            raw_type = item.get("ioc_type")
            indicator_type = self.TYPE_MAP.get(raw_type)
            value = item.get("ioc")

            if not indicator_type or not value:
                continue

            confidence = item.get("confidence_level", 0)

            if not isinstance(confidence, int):
                confidence = 0

            confidence = max(0, min(100, confidence))

            normalized.append(
                FeedIOC(
                    value=str(value).strip(),
                    type=indicator_type,
                    source=self.name,
                    source_ref=str(item.get("id", "")) or None,
                    first_seen=self._parse_date(
                        item.get("first_seen")
                    ),
                    last_seen=self._parse_date(
                        item.get("last_seen")
                    ),
                    confidence=confidence,
                    raw_data={
                        "ioc_type": raw_type,
                        "threat_type": item.get("threat_type"),
                        "malware": item.get("malware"),
                        "reporter": item.get("reporter"),
                        "reference": item.get("reference"),
                        "tags": item.get("tags") or [],
                        "payload": item,
                    },
                )
            )

        return normalized
