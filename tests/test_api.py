def test_health_endpoints(client):
    assert client.get("/health/live").json() == {"status": "alive"}
    assert client.get("/health/ready").status_code == 200


def test_asset_and_finding_lifecycle(client):
    asset_response = client.post(
        "/api/v1/assets",
        json={
            "external_id": "lab-asset-001",
            "hostname": "ubuntu-lab",
            "environment": "test",
            "criticality": 5,
            "internet_exposed": False,
        },
    )
    assert asset_response.status_code == 201
    asset_id = asset_response.json()["id"]

    finding_response = client.post(
        "/api/v1/findings",
        json={
            "asset_id": asset_id,
            "cve_id": "CVE-2024-12345",
            "cvss_score": 9.8,
            "known_exploited": True,
            "source": "synthetic-test",
        },
    )
    assert finding_response.status_code == 201
    finding_id = finding_response.json()["id"]

    priority = client.get(f"/api/v1/findings/{finding_id}/priority")
    assert priority.status_code == 200
    assert priority.json()["priority"] == "critical"
    assert priority.json()["score"] == 100


def test_duplicate_asset_returns_conflict(client):
    payload = {"external_id": "same-id", "hostname": "host-a"}
    assert client.post("/api/v1/assets", json=payload).status_code == 201
    assert client.post("/api/v1/assets", json=payload).status_code == 409


def test_reject_invalid_cve(client):
    asset = client.post("/api/v1/assets", json={"external_id": "a-1", "hostname": "host"}).json()
    response = client.post(
        "/api/v1/findings",
        json={"asset_id": asset["id"], "cve_id": "not-a-cve", "cvss_score": 8},
    )
    assert response.status_code == 422
