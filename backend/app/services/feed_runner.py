from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy.orm import Session

from app.models.feed import FeedRun, ThreatFeed
from app.services.feeds.otx import OTXFeed
from app.services.feeds.urlhaus import URLhausFeed
from app.services.feeds.threatfox import ThreatFoxFeed
from app.services.ingestion import ingest_feed_data
from app.services.audit import write_audit_log


FEED_REGISTRY = {
    "otx": OTXFeed,
    "alienvault otx": OTXFeed,
    "urlhaus": URLhausFeed,
    "threatfox": ThreatFoxFeed,
}


def get_feed_connector(provider: str):
    """Return the connector registered for a feed provider."""
    connector_class = FEED_REGISTRY.get(provider.strip().lower())

    if connector_class is None:
        raise ValueError("Unsupported threat feed provider")

    return connector_class()


def run_feed(db: Session, feed: ThreatFeed) -> FeedRun:
    """
    Execute one feed run.

    The running record is committed before connector initialization
    and external fetching, so failures can be recorded.
    """
    if not feed.enabled:
        raise ValueError("Cannot run a disabled feed")

    feed_id = feed.id

    feed_run = FeedRun(
        feed_id=feed_id,
        status="running",
    )
    db.add(feed_run)
    db.commit()
    db.refresh(feed_run)

    run_id: UUID = feed_run.id

    try:
        connector = get_feed_connector(feed.provider)
        iocs = connector.fetch()

        counts = ingest_feed_data(
            db=db,
            feed=feed,
            feed_run=feed_run,
            iocs=iocs,
        )

        feed_run.fetched_count = counts["fetched"]
        feed_run.inserted_count = counts["inserted"]
        feed_run.updated_count = counts["updated"]
        feed_run.duplicate_count = counts["duplicates"]
        feed_run.status = "success"
        feed_run.completed_at = datetime.now(timezone.utc)

        feed.last_run_at = feed_run.completed_at

        write_audit_log(
            db=db,
            action="feed.ingestion.completed",
            correlation_id=str(run_id),
            entity_type="feed_run",
            entity_id=str(run_id),
            details={
                "feed_id": str(feed_id),
                "provider": feed.provider,
                "fetched": counts["fetched"],
                "inserted": counts["inserted"],
                "updated": counts["updated"],
                "duplicates": counts["duplicates"],
            },
        )

        db.commit()
        db.refresh(feed_run)

        return feed_run

    except Exception as exc:
        db.rollback()

        failed_run = db.get(FeedRun, run_id)
        failed_feed = db.get(ThreatFeed, feed_id)

        if failed_run is None:
            raise RuntimeError(
                "Feed run record could not be recovered"
            ) from exc

        failed_run.status = "failed"
        failed_run.error_message = (
            f"Feed execution failed ({type(exc).__name__})."
        )
        failed_run.completed_at = datetime.now(timezone.utc)

        if failed_feed is not None:
            failed_feed.last_run_at = failed_run.completed_at

        write_audit_log(
            db=db,
            action="feed.ingestion.failed",
            correlation_id=str(run_id),
            entity_type="feed_run",
            entity_id=str(run_id),
            details={
                "feed_id": str(feed_id),
                "provider": failed_feed.provider if failed_feed else feed.provider,
                "error_type": type(exc).__name__,
            },
        )

        db.commit()
        db.refresh(failed_run)

        return failed_run
