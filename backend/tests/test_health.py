import uuid

from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_health_check():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy",
        "service": "ThreatLens API",
    }

    correlation_id = response.headers.get("x-correlation-id")
    assert correlation_id is not None
    assert str(uuid.UUID(correlation_id)) == correlation_id
