from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.jobstores.base import ConflictingIdError
from sqlalchemy import select

from app.core.database import SessionLocal
from app.models.feed import ThreatFeed
from app.services.feed_runner import run_feed


scheduler = BackgroundScheduler(timezone="UTC")


def execute_scheduled_feed(feed_id: str):
    db = SessionLocal()

    try:
        feed = db.scalar(
            select(ThreatFeed).where(
                ThreatFeed.id == feed_id,
                ThreatFeed.enabled.is_(True),
            )
        )

        if feed is None:
            return

        run_feed(db, feed)

    finally:
        db.close()


def refresh_feed_schedule():
    db = SessionLocal()

    try:
        feeds = db.scalars(
            select(ThreatFeed).where(ThreatFeed.enabled.is_(True))
        ).all()

        active_job_ids = set()

        for feed in feeds:
            job_id = f"feed_{feed.id}"
            active_job_ids.add(job_id)

            scheduler.add_job(
                execute_scheduled_feed,
                trigger="interval",
                minutes=feed.poll_interval_minutes,
                args=[str(feed.id)],
                id=job_id,
                replace_existing=True,
                max_instances=1,
                coalesce=True,
            )

        for job in scheduler.get_jobs():
            if job.id.startswith("feed_") and job.id not in active_job_ids:
                scheduler.remove_job(job.id)

    finally:
        db.close()


def start_scheduler():
    if scheduler.running:
        return

    refresh_feed_schedule()
    scheduler.start()


def stop_scheduler():
    if scheduler.running:
        scheduler.shutdown(wait=False)
