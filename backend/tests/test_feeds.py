from app.services.feeds.otx import OTXFeed
from app.services.feeds.urlhaus import URLhausFeed
from app.services.feeds.threatfox import ThreatFoxFeed


def test_otx_normalization():
    feed = OTXFeed(api_key="test-key")
    payload = {
        "results": [{
            "id": "pulse-001",
            "name": "Test Pulse",
            "indicators": [{
                "type": "IPv4",
                "indicator": "8.8.8.8"
            }]
        }]
    }

    result = feed._normalize_pulses(payload)

    assert len(result) == 1
    assert result[0].value == "8.8.8.8"
    assert result[0].type == "ip"
    assert result[0].source == "AlienVault OTX"
    assert result[0].source_ref == "pulse-001"


def test_urlhaus_normalization():
    feed = URLhausFeed()
    payload = {
        "query_status": "ok",
        "urls": [{
            "id": "12345",
            "url": "http://malicious.example/test",
            "threat": "malware_download",
            "url_status": "online",
            "host": "malicious.example",
            "tags": ["malware"]
        }]
    }

    result = feed._normalize_response(payload)

    assert len(result) == 1
    assert result[0].value == "http://malicious.example/test"
    assert result[0].type == "url"
    assert result[0].source == "URLhaus"
    assert result[0].source_ref == "12345"


def test_threatfox_normalization():
    feed = ThreatFoxFeed(api_key="test-key")
    payload = {
        "query_status": "ok",
        "data": [{
            "id": "98765",
            "ioc": "malicious.example",
            "ioc_type": "domain",
            "confidence_level": 2,
            "first_seen": "2026-11-25 10:00:00 UTC",
            "last_seen": "2026-11-25 11:00:00 UTC",
            "threat_type": "botnet_cc",
            "malware": "TestMalware",
            "reporter": "test",
            "tags": ["botnet"]
        }]
    }

    result = feed._normalize_response(payload)

    assert len(result) == 1
    assert result[0].value == "malicious.example"
    assert result[0].type == "domain"
    assert result[0].source == "ThreatFox"
    assert result[0].source_ref == "98765"


def test_empty_feed_responses():
    assert OTXFeed(api_key="test-key")._normalize_pulses({}) == []
    assert URLhausFeed()._normalize_response(
        {"query_status": "no_results"}
    ) == []
    assert ThreatFoxFeed(api_key="test-key")._normalize_response(
        {"query_status": "no_result"}
    ) == []
