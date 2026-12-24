
import os
from typing import Any

import httpx

from app.services.feeds.base import BaseFeed, FeedIOC


class URLhausFeed(BaseFeed):
    name = "URLhaus"

    API_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
    TIMEOUT = 30.0

    def __init__(self, api_key: str | None = None):
        self.api_key = api_key or os.getenv("URLHAUS_API_KEY")

        if not self.api_key:
            raise RuntimeError("URLHAUS_API_KEY is not configured")

    def fetch(self) -> list[FeedIOC]:
        headers = {
            "Auth-Key": self.api_key,
            "Accept": "application/json",
        }

        with httpx.Client(
            timeout=self.TIMEOUT,
            follow_redirects=True,
        ) as client:
            response = client.get(
                self.API_URL,
                headers=headers,
            )
            response.raise_for_status()
            payload = response.json()

        return self._normalize_response(payload)

    def _normalize_response(
        self,
        payload: dict[str, Any],
    ) -> list[FeedIOC]:
        normalized: list[FeedIOC] = []

        if payload.get("query_status") != "ok":
            return normalized

        for item in payload.get("urls", []):
            value = item.get("url")

            if not value:
                continue

            normalized.append(
                FeedIOC(
                    value=str(value).strip(),
                    type="url",
                    source=self.name,
                    source_ref=str(item.get("id", "")) or None,
                    confidence=0,
                    raw_data={
                        "threat": item.get("threat"),
                        "url_status": item.get("url_status"),
                        "host": item.get("host"),
                        "date_added": item.get("date_added"),
                        "tags": item.get("tags", []),
                        "payload": item,
                    },
                )
            )

        return normalized
