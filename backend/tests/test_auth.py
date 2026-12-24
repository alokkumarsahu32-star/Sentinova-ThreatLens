from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.api.v1 import auth as auth_module
from app.main import app


class FakeQuery:
    def __init__(self, user):
        self.user = user

    def filter(self, *args, **kwargs):
        return self

    def first(self):
        return self.user


class FakeDB:
    def __init__(self, user=None):
        self.user = user
        self.audit_entries = []
        self.commit_count = 0

    def query(self, model):
        return FakeQuery(self.user)

    def add(self, entry):
        self.audit_entries.append(entry)

    def commit(self):
        self.commit_count += 1


@pytest.fixture
def client():
    app.dependency_overrides[auth_module.get_db] = lambda: FakeDB()

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


def test_login_invalid_user_returns_401(client):
    fake_db = FakeDB()
    app.dependency_overrides[auth_module.get_db] = lambda: fake_db

    response = client.post(
        "/api/v1/auth/login",
        json={
            "email": "unknown@example.com",
            "password": "wrong-password",
        },
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid email or password"
    assert len(fake_db.audit_entries) == 1
    assert fake_db.audit_entries[0].action == "auth.login.failure"
    assert fake_db.audit_entries[0].details == {
        "reason": "invalid_credentials"
    }
    assert fake_db.commit_count == 1


def test_login_success_returns_access_token(client, monkeypatch):
    user = SimpleNamespace(
        id=1,
        email="test@example.com",
        password_hash="fake-hash",
        is_active=True,
    )
    fake_db = FakeDB(user)
    app.dependency_overrides[auth_module.get_db] = lambda: fake_db

    monkeypatch.setattr(
        auth_module,
        "verify_password",
        lambda password, password_hash: True,
    )
    monkeypatch.setattr(
        auth_module,
        "create_access_token",
        lambda user_id: "test-access-token",
    )

    response = client.post(
        "/api/v1/auth/login",
        json={
            "email": "test@example.com",
            "password": "correct-password",
        },
    )

    assert response.status_code == 200
    assert response.json()["access_token"] == "test-access-token"
    assert response.json()["token_type"] == "bearer"
    assert len(fake_db.audit_entries) == 1
    assert fake_db.audit_entries[0].action == "auth.login.success"
    assert fake_db.audit_entries[0].details == {"result": "success"}
    assert fake_db.commit_count == 1


def test_login_inactive_user_returns_403(client, monkeypatch):
    user = SimpleNamespace(
        id=2,
        email="inactive@example.com",
        password_hash="fake-hash",
        is_active=False,
    )
    fake_db = FakeDB(user)
    app.dependency_overrides[auth_module.get_db] = lambda: fake_db

    monkeypatch.setattr(
        auth_module,
        "verify_password",
        lambda password, password_hash: True,
    )

    response = client.post(
        "/api/v1/auth/login",
        json={
            "email": "inactive@example.com",
            "password": "correct-password",
        },
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "User account is inactive"
    assert len(fake_db.audit_entries) == 1
    assert fake_db.audit_entries[0].action == "auth.login.failure"
    assert fake_db.audit_entries[0].details == {
        "reason": "inactive_account"
    }
    assert fake_db.commit_count == 1
