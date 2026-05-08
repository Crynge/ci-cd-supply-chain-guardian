from __future__ import annotations

import os

import httpx


def main() -> None:
    base_url = os.environ.get("API_BASE_URL", "http://127.0.0.1:8010")

    with httpx.Client(base_url=base_url, timeout=20.0) as client:
        health = client.get("/health")
        fixtures = client.get("/api/fixtures")
        research = client.get("/api/research/summary")
        risky = client.post("/api/scan/fixture", json={"fixture_id": "team-pcp-style"})
        hardened = client.post("/api/scan/fixture", json={"fixture_id": "hardened-oidc-release"})

    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert fixtures.status_code == 200
    assert len(fixtures.json()["fixtures"]) >= 2
    assert research.status_code == 200
    assert research.json()["as_of"] == "2026-05-08"
    assert risky.status_code == 200
    assert risky.json()["risk_posture"] == "critical"
    assert hardened.status_code == 200
    assert hardened.json()["risk_score"] < risky.json()["risk_score"]

    print("API smoke passed.")


if __name__ == "__main__":
    main()

