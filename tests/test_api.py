import json

from fastapi.testclient import TestClient

from cloudlog_sentinel.api import MAX_REQUEST_BYTES, app

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_frontend_is_served_from_the_same_origin():
    page = client.get("/")
    script = client.get("/static/app.js")
    stylesheet = client.get("/static/styles.css")
    favicon = client.get("/static/favicon.svg")
    assert page.status_code == script.status_code == stylesheet.status_code == favicon.status_code == 200
    assert 'id="log-input"' in page.text
    assert "/static/app.js" in page.text
    assert "innerHTML" not in script.text
    assert "@media (max-width: 820px)" in stylesheet.text
    assert "@media (max-width: 600px)" in stylesheet.text
    assert "prefers-reduced-motion" in stylesheet.text


def test_analyze_returns_structured_incidents():
    logs = "\n".join(
        f'{{"timestamp":"2026-12-10T09:00:{second:02d}Z","level":"ERROR",'
        '"service":"api","message":"Connection to db refused"}'
        for second in range(6)
    )
    response = client.post("/api/analyze", json={"log_text": logs})
    assert response.status_code == 200
    report = response.json()
    assert report["summary"]["total_events"] == 6
    assert report["incidents"][0]["rule"] == "repeated_failure"
    assert report["incidents"][0]["id"] == "INC-001"
    assert report["inputs"][0]["file"] == "request.log"


def test_analyze_rejects_empty_and_malformed_requests():
    assert client.post("/api/analyze", json={"log_text": "  \n"}).status_code == 422
    assert client.post("/api/analyze", json={}).status_code == 422
    assert client.post("/api/analyze", content="not-json").status_code == 422


def test_analyze_rejects_oversized_request_body():
    oversized = json.dumps({"log_text": "x" * MAX_REQUEST_BYTES}).encode()
    response = client.post(
        "/api/analyze",
        content=oversized,
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413
