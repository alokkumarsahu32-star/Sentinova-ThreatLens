from types import SimpleNamespace
from uuid import uuid4

from app.services.ingestion import ingest_feed_data


def test_empty_feed_returns_zero_counts():
    db = SimpleNamespace()
    feed = SimpleNamespace(id=uuid4())
    feed_run = SimpleNamespace(id=uuid4())

    result = ingest_feed_data(db, feed, feed_run, [])

    assert result == {
        "fetched": 0,
        "inserted": 0,
        "updated": 0,
        "duplicates": 0,
    }
