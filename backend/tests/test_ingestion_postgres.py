from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.models.feed import FeedRun, IndicatorSource, ThreatFeed
from app.models.audit_log import AuditLog
from app.models.indicator import Indicator
from app.services.feeds.base import FeedIOC
from app.services.ingestion import ingest_feed_data


def create_feed(db, provider="ThreatFox"):
    feed = ThreatFeed(
        name=provider,
        provider=provider,
        enabled=True,
        poll_interval_minutes=60,
    )
    db.add(feed)
    db.flush()
    return feed


def create_feed_run(db, feed):
    run = FeedRun(feed_id=feed.id, status="running")
    db.add(run)
    db.flush()
    return run


def make_ioc(first_seen, last_seen, confidence=80):
    return FeedIOC(
        value="integration-test.example",
        type="domain",
        source="ThreatFox",
        source_ref="test-123",
        first_seen=first_seen,
        last_seen=last_seen,
        confidence=confidence,
        raw_data={"test": True},
    )


def test_postgres_inserts_indicator_and_source(db_session):
    feed = create_feed(db_session)
    run = create_feed_run(db_session, feed)

    first_seen = datetime(2026, 12, 1, tzinfo=timezone.utc)
    last_seen = datetime(2026, 12, 2, tzinfo=timezone.utc)

    result = ingest_feed_data(
        db_session,
        feed,
        run,
        [make_ioc(first_seen, last_seen)],
    )
    db_session.flush()

    indicator = (
        db_session.query(Indicator)
        .filter_by(value="integration-test.example")
        .one()
    )
    source = (
        db_session.query(IndicatorSource)
        .filter_by(indicator_id=indicator.id, feed_id=feed.id)
        .one()
    )

    assert result == {
        "fetched": 1,
        "inserted": 1,
        "updated": 0,
        "duplicates": 0,
    }
    assert indicator.type == "domain"
    assert indicator.confidence == 80
    assert source.source_ref == "test-123"
    assert source.confidence == 80
    assert source.feed_run_id == run.id


def test_postgres_updates_duplicate_and_preserves_analyst_fields(db_session):
    feed = create_feed(db_session)
    first_run = create_feed_run(db_session, feed)

    old_first = datetime(2026, 12, 2, tzinfo=timezone.utc)
    old_last = datetime(2026, 12, 3, tzinfo=timezone.utc)

    ingest_feed_data(
        db_session,
        feed,
        first_run,
        [make_ioc(old_first, old_last)],
    )
    db_session.flush()

    indicator = (
        db_session.query(Indicator)
        .filter_by(value="integration-test.example")
        .one()
    )
    indicator.severity_score = 77
    indicator.tlp = "amber"
    indicator.status = "whitelisted"

    new_run = create_feed_run(db_session, feed)
    earlier = old_first - timedelta(days=2)
    later = old_last + timedelta(days=3)

    result = ingest_feed_data(
        db_session,
        feed,
        new_run,
        [make_ioc(earlier, later, confidence=90)],
    )
    db_session.flush()

    source = (
        db_session.query(IndicatorSource)
        .filter_by(indicator_id=indicator.id, feed_id=feed.id)
        .one()
    )

    assert result["inserted"] == 0
    assert result["duplicates"] == 1
    assert result["updated"] == 1
    assert indicator.first_seen == earlier
    assert indicator.last_seen == later
    assert indicator.severity_score == 77
    assert indicator.tlp == "amber"
    assert indicator.status == "whitelisted"
    assert source.first_seen == earlier
    assert source.last_seen == later
    assert source.confidence == 90
    assert source.feed_run_id == new_run.id


def test_postgres_keeps_provenance_per_feed(db_session):
    first_feed = create_feed(db_session, "ThreatFox")
    second_feed = create_feed(db_session, "URLhaus")
    first_run = create_feed_run(db_session, first_feed)
    second_run = create_feed_run(db_session, second_feed)

    now = datetime.now(timezone.utc)
    ioc = make_ioc(now, now)

    first_result = ingest_feed_data(
        db_session, first_feed, first_run, [ioc]
    )
    second_result = ingest_feed_data(
        db_session, second_feed, second_run, [ioc]
    )
    db_session.flush()

    indicators = (
        db_session.query(Indicator)
        .filter_by(value="integration-test.example")
        .all()
    )
    sources = (
        db_session.query(IndicatorSource)
        .filter_by(indicator_id=indicators[0].id)
        .all()
    )

    assert first_result["inserted"] == 1
    assert second_result["inserted"] == 0
    assert second_result["duplicates"] == 1
    assert len(indicators) == 1
    assert len(sources) == 2

def test_postgres_persists_failed_run_on_connector_initialization(
    db_session, monkeypatch
):
    from app.models.feed import FeedRun
    from app.services import feed_runner

    feed = create_feed(db_session, "OTX")
    db_session.flush()

    class FailingConnector:
        def __init__(self):
            raise RuntimeError("Simulated missing API key")

    monkeypatch.setitem(
        feed_runner.FEED_REGISTRY,
        "otx",
        FailingConnector,
    )

    result = feed_runner.run_feed(db_session, feed)

    persisted = db_session.get(FeedRun, result.id)

    assert persisted is not None
    assert persisted.status == "failed"
    assert persisted.completed_at is not None
    assert persisted.error_message == (
        "Feed execution failed (RuntimeError)."
    )

def test_postgres_feed_runner_success(db_session, monkeypatch):
    from app.models.feed import FeedRun
    from app.services import feed_runner

    feed = create_feed(db_session, "TestFeed")
    db_session.flush()

    class FakeConnector:
        def fetch(self):
            now = datetime.now(timezone.utc)
            return [
                FeedIOC(
                    value="runner-success.example",
                    type="domain",
                    source="TestFeed",
                    source_ref="runner-001",
                    first_seen=now,
                    last_seen=now,
                    confidence=85,
                    raw_data={"test": True},
                )
            ]

    monkeypatch.setitem(
        feed_runner.FEED_REGISTRY,
        "testfeed",
        FakeConnector,
    )

    result = feed_runner.run_feed(db_session, feed)

    persisted = db_session.get(FeedRun, result.id)

    assert persisted.status == "success"
    assert persisted.fetched_count == 1
    assert persisted.inserted_count == 1
    assert persisted.updated_count == 0
    assert persisted.duplicate_count == 0
    assert persisted.completed_at is not None
    assert feed.last_run_at is not None

def test_postgres_disabled_feed_is_not_executed(db_session):
    import pytest

    from app.models.feed import FeedRun
    from app.services.feed_runner import run_feed

    feed = create_feed(db_session, "DisabledTestFeed")
    feed.enabled = False
    db_session.flush()

    with pytest.raises(ValueError, match="disabled feed"):
        run_feed(db_session, feed)

    runs = (
        db_session.query(FeedRun)
        .filter_by(feed_id=feed.id)
        .count()
    )

    assert runs == 0

def test_postgres_persists_failed_run_on_fetch_error(
    db_session, monkeypatch
):
    from app.models.feed import FeedRun
    from app.services import feed_runner

    feed = create_feed(db_session, "FetchFailureTest")
    db_session.flush()

    class FailingConnector:
        def fetch(self):
            raise RuntimeError("Simulated fetch failure")

    monkeypatch.setitem(
        feed_runner.FEED_REGISTRY,
        "fetchfailuretest",
        FailingConnector,
    )

    result = feed_runner.run_feed(db_session, feed)

    persisted = db_session.get(FeedRun, result.id)

    assert persisted is not None
    assert persisted.status == "failed"
    assert persisted.completed_at is not None
    assert persisted.error_message == (
        "Feed execution failed (RuntimeError)."
    )

def test_postgres_feed_runner_success_writes_audit_log(
    db_session, monkeypatch
):
    from app.services import feed_runner

    feed = create_feed(db_session, "AuditSuccessTest")

    class FakeConnector:
        def fetch(self):
            now = datetime.now(timezone.utc)
            return [
                FeedIOC(
                    value="audit-success.example",
                    type="domain",
                    source="AuditSuccessTest",
                    source_ref="audit-001",
                    first_seen=now,
                    last_seen=now,
                    confidence=85,
                    raw_data={"test": True},
                )
            ]

    monkeypatch.setitem(
        feed_runner.FEED_REGISTRY,
        "auditsuccesstest",
        FakeConnector,
    )

    result = feed_runner.run_feed(db_session, feed)

    audit_entry = (
        db_session.query(AuditLog)
        .filter_by(
            action="feed.ingestion.completed",
            entity_id=str(result.id),
        )
        .one()
    )

    assert audit_entry.correlation_id == str(result.id)
    assert audit_entry.entity_type == "feed_run"
    assert audit_entry.details["feed_id"] == str(feed.id)
    assert audit_entry.details["fetched"] == 1
    assert audit_entry.details["inserted"] == 1


def test_postgres_feed_runner_failure_writes_audit_log(
    db_session, monkeypatch
):
    from app.services import feed_runner

    feed = create_feed(db_session, "AuditFailureTest")

    class FailingConnector:
        def __init__(self):
            raise RuntimeError("Simulated connector failure")

    monkeypatch.setitem(
        feed_runner.FEED_REGISTRY,
        "auditfailuretest",
        FailingConnector,
    )

    result = feed_runner.run_feed(db_session, feed)

    audit_entry = (
        db_session.query(AuditLog)
        .filter_by(
            action="feed.ingestion.failed",
            entity_id=str(result.id),
        )
        .one()
    )

    assert result.status == "failed"
    assert audit_entry.correlation_id == str(result.id)
    assert audit_entry.entity_type == "feed_run"
    assert audit_entry.details["feed_id"] == str(feed.id)
    assert audit_entry.details["error_type"] == "RuntimeError"

