
import pytest
from fastapi.testclient import TestClient

from app.core.database import get_db
from app.core.permissions import get_current_user
from app.main import app
from app.models import Permission, Role, RolePermission, User
from app.models.audit_log import AuditLog
from app.models.feed import FeedRun, ThreatFeed
from app.services import feed_runner


@pytest.fixture
def setup_client(db_session):
    role = Role(
        name="Feed API Test Administrator",
        description="Test role",
    )
    permission = Permission(
        name="configure_feeds_integrations",
        description="Configure threat feeds",
    )

    db_session.add_all([role, permission])
    db_session.flush()

    role_permission = RolePermission(
        role_id=role.id,
        permission_id=permission.id,
        access_level="full",
    )
    user = User(
        email="feed-api-test@example.com",
        password_hash="test-hash",
        is_active=True,
        role_id=role.id,
    )

    db_session.add_all([role_permission, user])
    db_session.flush()

    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_current_user] = lambda: user

    with TestClient(app) as client:
        yield client, db_session, user, role_permission

    app.dependency_overrides.clear()


def create_test_feed(db, provider="URLhaus"):
    feed = ThreatFeed(
        name=provider,
        provider=provider,
        enabled=True,
        poll_interval_minutes=60,
    )
    db.add(feed)
    db.flush()
    return feed


def test_list_feeds(setup_client):
    client, db, user, role_permission = setup_client
    create_test_feed(db)

    response = client.get("/api/v1/feeds")

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["provider"] == "URLhaus"
    assert "config" not in response.json()[0]


def test_get_feed(setup_client):
    client, db, user, role_permission = setup_client
    feed = create_test_feed(db)

    response = client.get(f"/api/v1/feeds/{feed.id}")

    assert response.status_code == 200
    assert response.json()["name"] == "URLhaus"


def test_get_missing_feed_returns_404(setup_client):
    client, db, user, role_permission = setup_client

    response = client.get(
        "/api/v1/feeds/00000000-0000-0000-0000-000000000001"
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Threat feed not found"


def test_list_feed_runs(setup_client):
    client, db, user, role_permission = setup_client
    feed = create_test_feed(db)

    run = FeedRun(
        feed_id=feed.id,
        status="success",
        fetched_count=5,
        inserted_count=3,
        updated_count=1,
        duplicate_count=1,
    )
    db.add(run)
    db.flush()

    response = client.get(
        f"/api/v1/feeds/{feed.id}/runs"
    )

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["status"] == "success"
    assert response.json()[0]["fetched_count"] == 5


def test_manual_feed_run_success_and_audit(setup_client, monkeypatch):
    client, db, user, role_permission = setup_client
    feed = create_test_feed(db, "TestProvider")

    class EmptyConnector:
        def fetch(self):
            return []

    monkeypatch.setitem(
        feed_runner.FEED_REGISTRY,
        "testprovider",
        EmptyConnector,
    )

    response = client.post(
        f"/api/v1/feeds/{feed.id}/run"
    )

    assert response.status_code == 200
    assert response.json()["status"] == "success"
    assert response.json()["fetched_count"] == 0

    audit_entry = (
        db.query(AuditLog)
        .filter_by(action="feed.run")
        .one()
    )

    assert audit_entry.actor_user_id == user.id
    assert audit_entry.entity_type == "feed_run"
    assert audit_entry.entity_id == response.json()["id"]


def test_disabled_feed_returns_409(setup_client):
    client, db, user, role_permission = setup_client
    feed = create_test_feed(db, "DisabledProvider")
    feed.enabled = False
    db.flush()

    response = client.post(
        f"/api/v1/feeds/{feed.id}/run"
    )

    assert response.status_code == 409
    assert response.json()["detail"] == "Cannot run a disabled feed"


def test_missing_permission_returns_403(setup_client):
    client, db, user, role_permission = setup_client

    db.delete(role_permission)
    db.flush()

    response = client.get("/api/v1/feeds")

    assert response.status_code == 403
    assert response.json()["detail"] == (
        "You do not have permission to perform this action"
    )
