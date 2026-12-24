
import os
from typing import Any

import httpx

from app.services.feeds.base import BaseFeed, FeedIOC


class OTXFeed(BaseFeed):
    name = "AlienVault OTX"

    BASE_URL = "https://otx.alienvault.com/api/v1"
    TIMEOUT = 30.0

    TYPE_MAP = {
        "IPv4": "ip",
        "IPv6": "ip",
        "domain": "domain",
        "hostname": "domain",
        "URL": "url",
        "FileHash-MD5": "hash_md5",
        "FileHash-SHA1": "hash_sha1",
        "FileHash-SHA256": "hash_sha256",
        "email": "email",
        "CVE": "cve",
    }

    def __init__(self, api_key: str | None = None):
        self.api_key = api_key or os.getenv("OTX_API_KEY")

        if not self.api_key:
            raise RuntimeError("OTX_API_KEY is not configured")

    def fetch(self) -> list[FeedIOC]:
        headers = {
            "X-OTX-API-KEY": self.api_key,
            "Accept": "application/json",
        }

        params = {"limit": 100, "page": 1}

        with httpx.Client(
            timeout=self.TIMEOUT,
            follow_redirects=True,
        ) as client:
            response = client.get(
                f"{self.BASE_URL}/pulses/subscribed",
                headers=headers,
                params=params,
            )
            response.raise_for_status()
            payload = response.json()

        return self._normalize_pulses(payload)

    def _normalize_pulses(
        self,
        payload: dict[str, Any],
    ) -> list[FeedIOC]:
        normalized: list[FeedIOC] = []

        for pulse in payload.get("results", []):
            pulse_id = pulse.get("id")

            for item in pulse.get("indicators", []):
                raw_type = item.get("type")
                indicator_type = self.TYPE_MAP.get(raw_type)

                value = item.get("indicator")

                if not indicator_type or not value:
                    continue

                normalized.append(
                    FeedIOC(
                        value=str(value).strip(),
                        type=indicator_type,
                        source=self.name,
                        source_ref=str(pulse_id) if pulse_id else None,
                        confidence=0,
                        raw_data={
                            "pulse_name": pulse.get("name"),
                            "indicator_type": raw_type,
                            "indicator": item,
                        },
                    )
                )

        return normalized
