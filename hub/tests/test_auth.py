"""Fix 3: every endpoint refuses callers without a valid agent token or admin login."""
from app.auth import issue_session, read_session

OBS = {"site_id": "STORE-001", "ip_address": "10.10.1.50", "mac_address": "00:1A:2B:3C:4D:5E"}


def test_ingest_rejects_missing_and_bad_tokens(client):
    assert client.post("/api/v1/ingest/passive", json=OBS).status_code == 401
    resp = client.post("/api/v1/ingest/passive", json=OBS, headers={"Authorization": "Bearer nope"})
    assert resp.status_code == 401


def test_ingest_accepts_valid_token(client, agent_token):
    resp = client.post("/api/v1/ingest/passive", json=OBS, headers={"Authorization": f"Bearer {agent_token}"})
    assert resp.status_code == 200


def test_store_token_cannot_report_for_another_store(client, agent_token):
    spoof = {**OBS, "site_id": "STORE-042"}
    resp = client.post("/api/v1/ingest/passive", json=spoof, headers={"Authorization": f"Bearer {agent_token}"})
    assert resp.status_code == 403


def test_revoked_token_is_refused(client, agent_token):
    from app.database import AgentToken

    with client.session_factory() as db:
        db.query(AgentToken).update({"revoked": True})
        db.commit()
    resp = client.post("/api/v1/ingest/passive", json=OBS, headers={"Authorization": f"Bearer {agent_token}"})
    assert resp.status_code == 401


def test_admin_endpoints_need_login(client):
    assert client.get("/api/v1/assets").status_code == 401
    assert client.get("/api/v1/compliance/pci-exception-log").status_code == 401
    resp = client.post("/api/v1/gatekeeper/bulk-approve", json={"asset_ids": [1], "assigned_role": "Store Router"})
    assert resp.status_code == 401


def test_agent_token_does_not_grant_admin(client, agent_token):
    resp = client.get("/api/v1/assets", headers={"Authorization": f"Bearer {agent_token}"})
    assert resp.status_code == 401


def test_wrong_password_refused(client):
    resp = client.post("/api/v1/auth/login", json={"username": "secops", "password": "guess"})
    assert resp.status_code == 401


def test_login_then_access_then_logout(admin):
    assert admin.get("/api/v1/auth/me").json() == {"username": "secops", "role": "admin", "mfa": False}
    assert admin.get("/api/v1/assets").status_code == 200
    admin.post("/api/v1/auth/logout")
    assert admin.get("/api/v1/assets").status_code == 401


def test_tampered_or_expired_session_rejected(session_factory, monkeypatch):
    from datetime import datetime, timedelta, timezone
    import app.auth as auth

    with session_factory() as db:
        token = issue_session(db, "secops")
        db.commit()
        assert read_session(db, token).username == "secops"
        assert read_session(db, token[:-1] + ("0" if token[-1] != "0" else "1")) is None
        later = datetime.now(timezone.utc) + timedelta(days=2)
        monkeypatch.setattr(auth, "_now", lambda: later)
        assert read_session(db, token) is None
