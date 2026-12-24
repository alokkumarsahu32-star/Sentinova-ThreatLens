import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base, engine as app_engine
from app import models  # noqa: F401


@pytest.fixture()
def db_session():
    test_engine = create_engine(
        app_engine.url.set(database="threatlens_test_db"),
        pool_pre_ping=True,
    )

    connection = test_engine.connect()
    transaction = connection.begin()

    Base.metadata.create_all(bind=connection)

    TestingSessionLocal = sessionmaker(
        bind=connection,
        autoflush=False,
        autocommit=False,
        join_transaction_mode="create_savepoint",
    )

    session = TestingSessionLocal()

    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()
        test_engine.dispose()
