import importlib, os, pytest
from fastapi.testclient import TestClient

@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("AETHER_DB", str(tmp_path / "t.db")); monkeypatch.setenv("AETHER_SECRET", "x" * 32); monkeypatch.setenv("AETHER_SETUP_CODE", "code123")
    import main; importlib.reload(main); main._fails.clear()
    return TestClient(main.app)

def tok(c):
    r = c.post("/auth/setup", json={"password": "correct-horse-battery", "setup_code": "code123"}); assert r.status_code == 200
    return {"Authorization": "Bearer " + r.json()["token"]}

def test_health_open_and_honest(client):
    j = client.get("/health").json(); assert j["status"] == "ok" and j["components"]["hermes"] == "not_connected" and j["owner_set"] is False

def test_auth_required(client):
    assert client.get("/memory").status_code == 401 and client.get("/audit").status_code == 401

def test_setup_once_and_login(client):
    h = tok(client); assert client.post("/auth/setup", json={"password": "another-long-pass", "setup_code": "code123"}).status_code == 409
    assert client.post("/auth/login", json={"password": "bad"}).status_code == 401
    assert client.post("/auth/login", json={"password": "correct-horse-battery"}).status_code == 200
    assert client.get("/memory", headers=h).status_code == 200

def test_lockout_after_failures(client):
    tok(client)
    for _ in range(5): client.post("/auth/login", json={"password": "bad"})
    assert client.post("/auth/login", json={"password": "correct-horse-battery"}).status_code == 429

def test_memory_needs_approval_and_source(client):
    h = tok(client)
    assert client.post("/memory/propose", headers=h, json={"kind": "personal", "text": "x", "source": ""}).status_code == 400
    p = client.post("/memory/propose", headers=h, json={"kind": "project", "text": "Uses blue theme", "source": "chat 1"}).json()
    assert client.get("/memory", headers=h).json() == []
    assert len(client.get("/approvals", headers=h).json()) == 1
    r = client.post(f"/approvals/{p['proposal_id']}/approve", headers=h).json(); mid = r["memory_id"]
    items = client.get("/memory?q=blue", headers=h).json(); assert items[0]["source"] == "chat 1"
    client.patch(f"/memory/{mid}", headers=h, json={"pinned": True}); assert client.get("/memory", headers=h).json()[0]["pinned"] == 1
    client.delete(f"/memory/{mid}", headers=h); assert client.get("/memory", headers=h).json() == []

def test_reject_saves_nothing(client):
    h = tok(client); p = client.post("/memory/propose", headers=h, json={"kind": "personal", "text": "t", "source": "s"}).json()
    client.post(f"/approvals/{p['proposal_id']}/reject", headers=h); assert client.get("/memory", headers=h).json() == []

def test_hermes_delegation_never_fakes_success(client):
    h = tok(client); r = client.post("/delegate/hermes", headers=h, json={"title": "research"}).json()
    assert r["state"] == "blocked" and "not connected" in r["message"].lower()
    assert [a for a in client.get("/audit", headers=h).json() if a["action"] == "hermes.delegate"][0]["result"] == "blocked_not_connected"

def test_stop_all_cancels_running(client):
    h = tok(client); client.post("/tasks", headers=h, json={"title": "a"}); client.post("/tasks", headers=h, json={"title": "b"})
    assert client.post("/stop-all", headers=h).json()["cancelled"] == 2
    assert all(t["state"] == "cancelled" for t in client.get("/tasks", headers=h).json())

def test_revoked_device_loses_access(client):
    h = tok(client); did = client.get("/devices", headers=h).json()[0]["id"]
    client.post(f"/devices/{did}/revoke", headers=h); assert client.get("/memory", headers=h).status_code == 401

def test_audit_records_actions(client):
    h = tok(client); client.post("/stop-all", headers=h); acts = [a["action"] for a in client.get("/audit", headers=h).json()]
    assert "stop_all" in acts and "owner.setup" in acts

def test_setup_locked_without_code(client):
    assert client.post("/auth/setup", json={"password": "correct-horse-battery"}).status_code == 403
    assert client.post("/auth/setup", json={"password": "correct-horse-battery", "setup_code": "nope"}).status_code == 403
    assert client.get("/health").json()["owner_set"] is False
