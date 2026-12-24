from datetime import datetime, timezone

from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models.feed import FeedRun, IndicatorSource, ThreatFeed
from app.models.indicator import Indicator
from app.services.feeds.base import FeedIOC


def ingest_feed_data(
    db: Session,
    feed: ThreatFeed,
    feed_run: FeedRun,
    iocs: list[FeedIOC],
) -> dict[str, int]:
    """
    Persist normalized feed IOCs and source provenance.

    The caller owns the transaction and commits or rolls it back.
    PostgreSQL unique constraints handle concurrent duplicate inserts.
    """

    counts = {
        "fetched": len(iocs),
        "inserted": 0,
        "updated": 0,
        "duplicates": 0,
    }

    for ioc in iocs:
        value = ioc.value.strip()
        indicator_type = ioc.type

        if not value or not indicator_type:
            counts["duplicates"] += 1
            continue

        now = datetime.now(timezone.utc)

        indicator_stmt = (
            insert(Indicator)
            .values(
                type=indicator_type,
                value=value,
                confidence=ioc.confidence,
                first_seen=ioc.first_seen,
                last_seen=ioc.last_seen,
                created_at=now,
                updated_at=now,
            )
            .on_conflict_do_nothing(
                constraint="uq_indicators_type_value"
            )
            .returning(Indicator.id)
        )

        indicator_id = db.execute(
            indicator_stmt
        ).scalar_one_or_none()

        if indicator_id is not None:
            counts["inserted"] += 1
        else:
            counts["duplicates"] += 1

            existing = (
                db.query(Indicator)
                .filter(
                    Indicator.type == indicator_type,
                    Indicator.value == value,
                )
                .with_for_update()
                .one()
            )

            indicator_id = existing.id

            if ioc.first_seen is not None:
                existing.first_seen = (
                    min(existing.first_seen, ioc.first_seen)
                    if existing.first_seen is not None
                    else ioc.first_seen
                )

            if ioc.last_seen is not None:
                existing.last_seen = (
                    max(existing.last_seen, ioc.last_seen)
                    if existing.last_seen is not None
                    else ioc.last_seen
                )

        source_stmt = (
            insert(IndicatorSource)
            .values(
                indicator_id=indicator_id,
                feed_id=feed.id,
                feed_run_id=feed_run.id,
                source_ref=ioc.source_ref,
                first_seen=ioc.first_seen,
                last_seen=ioc.last_seen,
                confidence=ioc.confidence,
                raw_data=ioc.raw_data,
                observed_at=now,
            )
            .on_conflict_do_nothing(
                constraint="uq_indicator_sources_indicator_feed"
            )
            .returning(IndicatorSource.id)
        )

        source_id = db.execute(
            source_stmt
        ).scalar_one_or_none()

        if source_id is None:
            counts["updated"] += 1

            source = (
                db.query(IndicatorSource)
                .filter(
                    IndicatorSource.indicator_id == indicator_id,
                    IndicatorSource.feed_id == feed.id,
                )
                .with_for_update()
                .one()
            )

            source.feed_run_id = feed_run.id
            source.source_ref = ioc.source_ref
            source.first_seen = (
                min(source.first_seen, ioc.first_seen)
                if source.first_seen and ioc.first_seen
                else source.first_seen or ioc.first_seen
            )
            source.last_seen = (
                max(source.last_seen, ioc.last_seen)
                if source.last_seen and ioc.last_seen
                else source.last_seen or ioc.last_seen
            )
            source.confidence = ioc.confidence
            source.raw_data = ioc.raw_data
            source.observed_at = now

    return counts
