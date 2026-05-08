from fastapi.testclient import TestClient

from apps.api.app.main import app


client = TestClient(app)


def test_fixture_scan_endpoint() -> None:
    response = client.post("/api/scan/fixture", json={"fixture_id": "team-pcp-style"})
    body = response.json()

    assert response.status_code == 200
    assert body["risk_posture"] == "critical"
    assert body["repository"]["name"] == "team-pcp-style"


def test_research_endpoint() -> None:
    response = client.get("/api/research/summary")
    body = response.json()

    assert response.status_code == 200
    assert body["as_of"] == "2026-05-08"
    assert len(body["sources"]) >= 5

