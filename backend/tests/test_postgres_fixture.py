from sqlalchemy import inspect


def test_postgres_test_database_tables(db_session):
    inspector = inspect(db_session.get_bind())
    tables = set(inspector.get_table_names())

    expected = {
        "indicators",
        "threat_feeds",
        "feed_runs",
        "indicator_sources",
        "audit_logs",
    }

    assert expected.issubset(tables)
    print("Verified tables:", sorted(expected))
