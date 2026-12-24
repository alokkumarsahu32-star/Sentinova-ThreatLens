
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api.v1 import indicators as indicators_module
from app.core.permissions import require_permission
from app.main import app
from app.models.indicator import Indicator
from app.models.feed import FeedRun, IndicatorSource, ThreatFeed
from app.models.audit_log import AuditLog
from app.core.permissions import get_current_user


class FakeQuery:
    def __init__(self, items):
        self.items = items

    def filter(self, *args, **kwargs):
        return self

    def order_by(self, *args, **kwargs):
        return self

    def offset(self, value):
        self.items = self.items[value:]
        return self

    def limit(self, value):
        self.items = self.items[:value]
        return self

    def first(self):
        return self.items[0] if self.items else None

    def all(self):
        return self.items


class FakeDB:
    def __init__(self, items=None):
        self.items = items or []
        self.audit_entries = []
        self.commit_count = 0

    def query(self, model):
        return FakeQuery(self.items)

    def add(self, item):
        if isinstance(item, AuditLog):
            self.audit_entries.append(item)
            return

        item.id = uuid4()
        now = datetime.now(timezone.utc)
        item.created_at = now
        item.updated_at = now
        self.items.append(item)

    def flush(self):
        pass

    def commit(self):
        self.commit_count += 1

    def refresh(self, item):
        pass

    def rollback(self):
        pass

    def delete(self, item):
        self.items.remove(item)




@pytest.fixture
def setup_client():
    db = FakeDB()
    fake_user = SimpleNamespace(id=1)

    app.dependency_overrides[indicators_module.get_db] = lambda: db

    for route in indicators_module.router.routes:
        for dependency in route.dependant.dependencies:
            if dependency.name == "current_user":
                app.dependency_overrides[dependency.call] = (
                    lambda: fake_user
                )

    with TestClient(app) as client:
        yield client, db

    app.dependency_overrides.clear()




def make_indicator():
    now = datetime.now(timezone.utc)
    return Indicator(
        id=uuid4(),
        value="192.0.2.10",
        type="ip",
        severity_score=75,
        confidence=90,
        tlp="amber",
        tags=[],
        attack_techniques=[],
        status="active",
        first_seen=now,
        last_seen=now,
        created_at=now,
        updated_at=now,
    )


def test_create_indicator(setup_client):
    client, db = setup_client

    response = client.post(
        "/api/v1/indicators",
        json={
            "value": "192.0.2.10",
            "type": "ip",
            "severity_score": 75,
            "confidence": 90,
            "tlp": "amber",
            "status": "active",
        },
    )

    assert response.status_code == 201
    assert response.json()["value"] == "192.0.2.10"
    assert len(db.items) == 1

    assert len(db.audit_entries) == 1
    assert db.audit_entries[0].action == "indicator.create"
    assert db.audit_entries[0].entity_type == "indicator"
    assert db.audit_entries[0].actor_user_id == 1
    assert db.audit_entries[0].entity_id == str(db.items[0].id)
    assert db.commit_count == 1


def test_list_indicators(setup_client):
    client, db = setup_client
    db.items.append(make_indicator())

    response = client.get("/api/v1/indicators")

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["type"] == "ip"


def test_get_indicator(setup_client):
    client, db = setup_client
    indicator = make_indicator()
    db.items.append(indicator)

    response = client.get(f"/api/v1/indicators/{indicator.id}")

    assert response.status_code == 200
    assert response.json()["value"] == "192.0.2.10"


def test_get_missing_indicator_returns_404(setup_client):
    client, db = setup_client

    response = client.get(f"/api/v1/indicators/{uuid4()}")

    assert response.status_code == 404
    assert response.json()["detail"] == "Indicator not found"


def test_update_indicator(setup_client):
    client, db = setup_client
    indicator = make_indicator()
    db.items.append(indicator)

    response = client.patch(
        f"/api/v1/indicators/{indicator.id}",
        json={"severity_score": 95},
    )

    assert response.status_code == 200
    assert response.json()["severity_score"] == 95

    assert len(db.audit_entries) == 1
    assert db.audit_entries[0].action == "indicator.update"
    assert db.audit_entries[0].entity_type == "indicator"
    assert db.audit_entries[0].actor_user_id == 1
    assert db.audit_entries[0].entity_id == str(indicator.id)
    assert db.audit_entries[0].details == {
        "updated_fields": ["severity_score"]
    }
    assert db.commit_count == 1


def test_delete_indicator(setup_client):
    client, db = setup_client
    indicator = make_indicator()
    db.items.append(indicator)

    response = client.delete(
        f"/api/v1/indicators/{indicator.id}"
    )

    assert response.status_code == 204
    assert len(db.items) == 0

    assert len(db.audit_entries) == 1
    assert db.audit_entries[0].action == "indicator.delete"
    assert db.audit_entries[0].entity_type == "indicator"
    assert db.audit_entries[0].actor_user_id == 1
    assert db.audit_entries[0].entity_id == str(indicator.id)
    assert db.audit_entries[0].details == {"type": indicator.type}
    assert db.commit_count == 1


def test_delete_missing_indicator_returns_404(setup_client):
    client, db = setup_client

    response = client.delete(
        f"/api/v1/indicators/{uuid4()}"
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Indicator not found"
def test_create_indicator_with_metadata(setup_client):
    client, db = setup_client

    response = client.post(
        "/api/v1/indicators",
        json={
            "value": "192.0.2.20",
            "type": "ip",
            "severity_score": 80,
            "confidence": 95,
            "tlp": "amber",
            "status": "active",
            "tags": ["malware", "c2"],
            "attack_techniques": ["T1059", "T1071"],
            "analyst_notes": "Suspicious command and control server",
        },
    )

    assert response.status_code == 201
    result = response.json()

    assert result["tags"] == ["malware", "c2"]
    assert result["attack_techniques"] == ["T1059", "T1071"]
    assert result["analyst_notes"] == "Suspicious command and control server"


def test_update_indicator_metadata_and_clear_notes(setup_client):
    client, db = setup_client
    indicator = make_indicator()
    indicator.analyst_notes = "Old analyst note"
    db.items.append(indicator)

    response = client.patch(
        f"/api/v1/indicators/{indicator.id}",
        json={
            "tags": ["phishing"],
            "attack_techniques": ["T1566"],
            "analyst_notes": "Updated analyst note",
        },
    )

    assert response.status_code == 200
    result = response.json()

    assert result["tags"] == ["phishing"]
    assert result["attack_techniques"] == ["T1566"]
    assert result["analyst_notes"] == "Updated analyst note"

    clear_response = client.patch(
        f"/api/v1/indicators/{indicator.id}",
        json={"analyst_notes": None},
    )

    assert clear_response.status_code == 200
    assert clear_response.json()["analyst_notes"] is None

