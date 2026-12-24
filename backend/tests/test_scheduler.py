from datetime import datetime, timezone
from unittest.mock import patch

from app.models.feed import ThreatFeed
from app.workers import scheduler as feed_scheduler


def test_refresh_feed_schedule_adds_enabled_feeds(db_session):
    feed = ThreatFeed(
        name="Test OTX",
        provider="otx",
        enabled=True,
        poll_interval_minutes=30,
    )
    db_session.add(feed)
    db_session.commit()
    db_session.refresh(feed)

    with (
        patch.object(feed_scheduler, "SessionLocal") as session_factory,
        patch.object(feed_scheduler.scheduler, "add_job") as add_job,
        patch.object(feed_scheduler.scheduler, "get_jobs", return_value=[]),
    ):
        session_factory.return_value = db_session

        feed_scheduler.refresh_feed_schedule()

        add_job.assert_called_once()
        args = add_job.call_args.kwargs

        assert args["id"] == f"feed_{feed.id}"
        assert args["minutes"] == 30
        assert args["args"] == [str(feed.id)]


def test_refresh_feed_schedule_skips_disabled_feeds(db_session):
    feed = ThreatFeed(
        name="Disabled OTX",
        provider="otx",
        enabled=False,
        poll_interval_minutes=30,
    )
    db_session.add(feed)
    db_session.commit()

    with (
        patch.object(feed_scheduler, "SessionLocal") as session_factory,
        patch.object(feed_scheduler.scheduler, "add_job") as add_job,
        patch.object(feed_scheduler.scheduler, "get_jobs", return_value=[]),
    ):
        session_factory.return_value = db_session

        feed_scheduler.refresh_feed_schedule()

        add_job.assert_not_called()

def test_execute_scheduled_feed_runs_feed_and_closes_session():
    from types import SimpleNamespace

    feed = SimpleNamespace(id="test-feed-id", enabled=True)
    mock_db = patcher_db = None

    with (
        patch.object(feed_scheduler, "SessionLocal") as session_factory,
        patch.object(feed_scheduler, "run_feed") as run_feed,
    ):
        mock_db = session_factory.return_value
        mock_db.scalar.return_value = feed

        feed_scheduler.execute_scheduled_feed("test-feed-id")

        run_feed.assert_called_once_with(mock_db, feed)
        mock_db.close.assert_called_once()


def test_execute_scheduled_feed_skips_missing_feed():
    with (
        patch.object(feed_scheduler, "SessionLocal") as session_factory,
        patch.object(feed_scheduler, "run_feed") as run_feed,
    ):
        mock_db = session_factory.return_value
        mock_db.scalar.return_value = None

        feed_scheduler.execute_scheduled_feed("missing-feed-id")

        run_feed.assert_not_called()
        mock_db.close.assert_called_once()
