from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api.v1 import indicators as indicators_module
from app.main import app
from app.models.feed import FeedRun, IndicatorSource, ThreatFeed
from app.models.indicator import Indicator


@pytest.fixture
def provenance_client(db_session):
    fake_user = SimpleNamespace(id=1)

    app.dependency_overrides[indicators_module.get_db] = (
        lambda: db_session
    )

    for route in indicators_module.router.routes:
        for dependency in route.dependant.dependencies:
            if dependency.name == "current_user":
                app.dependency_overrides[dependency.call] = (
                    lambda: fake_user
                )

    with TestClient(app) as client:
        yield client

    app.dependency_overrides.clear()


def test_get_indicator_sources_returns_provenance(
    provenance_client, db_session
):
    now = datetime.now(timezone.utc)

    indicator = Indicator(
        value="provenance-test.example",
        type="domain",
        severity_score=70,
        confidence=85,
        tlp="amber",
        tags=[],
        attack_techniques=[],
        status="active",
        first_seen=now,
        last_seen=now,
    )

    feed = ThreatFeed(
        name="ThreatFox Test Feed",
        provider="ThreatFox",
        enabled=True,
        poll_interval_minutes=60,
    )

    db_session.add_all([indicator, feed])
    db_session.flush()

    feed_run = FeedRun(
        feed_id=feed.id,
        status="success",
        fetched_count=1,
        inserted_count=1,
        updated_count=0,
        duplicate_count=0,
        started_at=now,
        completed_at=now,
    )

    db_session.add(feed_run)
    db_session.flush()

    source = IndicatorSource(
        indicator_id=indicator.id,
        feed_id=feed.id,
        feed_run_id=feed_run.id,
        source_ref="test-source-123",
        first_seen=now,
        last_seen=now,
        confidence=85,
        raw_data={"test": True},
        observed_at=now,
    )

    db_session.add(source)
    db_session.flush()

    response = provenance_client.get(
        f"/api/v1/indicators/{indicator.id}/sources"
    )

    assert response.status_code == 200

    result = response.json()
    assert len(result) == 1
    assert result[0]["feed_name"] == "ThreatFox Test Feed"
    assert result[0]["feed_provider"] == "ThreatFox"
    assert result[0]["source_ref"] == "test-source-123"
    assert result[0]["confidence"] == 85
    assert result[0]["feed_run_status"] == "success"
    assert result[0]["feed_run_id"] == str(feed_run.id)


def test_get_indicator_sources_missing_indicator_returns_404(
    provenance_client,
):
    response = provenance_client.get(
        f"/api/v1/indicators/{uuid4()}/sources"
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Indicator not found"
