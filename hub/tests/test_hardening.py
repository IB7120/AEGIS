"""Step 11: login lockout, audit trail, Vault AppRole."""
from types import SimpleNamespace

import pytest

from app import main
from app.config import settings
from app.scanner import vault_client

GOOD = {"username": "secops", "password": "correct horse battery staple"}
BAD = {"username": "secops", "password": "guess"}


def test_lockout_after_five_failures_even_with_right_password(client):
    for _ in range(main.LOGIN_MAX_FAILURES):
        assert client.post("/api/v1/auth/login", json=BAD).status_code == 401
    assert client.post("/api/v1/auth/login", json=GOOD).status_code == 429


def test_success_resets_failure_count(client):
    for _ in range(main.LOGIN_MAX_FAILURES - 1):
        client.post("/api/v1/auth/login", json=BAD)
    assert client.post("/api/v1/auth/login", json=GOOD).status_code == 200
    for _ in range(main.LOGIN_MAX_FAILURES - 1):
        client.post("/api/v1/auth/login", json=BAD)
    assert client.post("/api/v1/auth/login", json=GOOD).status_code == 200


def test_lockout_is_per_username(client):
    for _ in range(main.LOGIN_MAX_FAILURES):
        client.post("/api/v1/auth/login", json={"username": "someone-else", "password": "x"})
    assert client.post("/api/v1/auth/login", json=GOOD).status_code == 200


def test_audit_trail_records_logins_and_actions(admin, agent_token):
    admin.post("/api/v1/ingest/passive", headers={"Authorization": f"Bearer {agent_token}"},
               json={"site_id": "STORE-001", "ip_address": "10.1.20.5", "mac_address": "00:11:22:33:44:55"})
    pending = admin.get("/api/v1/assets", params={"status": "PENDING_APPROVAL"}).json()
    ids = [a["id"] for a in pending]
    admin.post("/api/v1/gatekeeper/bulk-approve", json={"asset_ids": ids, "assigned_role": "POS Back-of-House System"})
    admin.get("/api/v1/compliance/pci-exception-log")
    events = admin.get("/api/v1/audit").json()
    actions = [e["action"] for e in events]
    assert "login_ok" in actions and "pci_export" in actions
    if ids:
        approved = next(e for e in events if e["action"] == "assets_approved")
        assert approved["actor"] == "secops" and approved["detail"]["count"] == len(ids)


def test_audit_needs_login(client):
    assert client.get("/api/v1/audit").status_code == 401


class FakeHvac:
    def __init__(self):
        self.token = None
        self.logins = []
        self.auth = SimpleNamespace(approle=SimpleNamespace(login=self._login))

    def _login(self, role_id, secret_id, mount_point):
        self.logins.append((role_id, secret_id, mount_point))
        self.token = "short-lived"


def test_vault_prefers_approle(monkeypatch):
    monkeypatch.setattr(settings, "vault_role_id", "role")
    monkeypatch.setattr(settings, "vault_secret_id", "secret")
    monkeypatch.setattr(settings, "vault_token", "static")
    fake = FakeHvac()
    vault_client.ZoneVaultClient(client=fake)
    assert fake.logins == [("role", "secret", "approle")] and fake.token == "short-lived"


def test_vault_static_token_fallback_and_unconfigured(monkeypatch):
    monkeypatch.setattr(settings, "vault_role_id", "")
    monkeypatch.setattr(settings, "vault_secret_id", "")
    monkeypatch.setattr(settings, "vault_token", "static")
    fake = FakeHvac()
    vault_client.ZoneVaultClient(client=fake)
    assert fake.token == "static" and not fake.logins
    monkeypatch.setattr(settings, "vault_token", "")
    with pytest.raises(RuntimeError, match="isn't configured"):
        vault_client.ZoneVaultClient(client=FakeHvac())


OBS = {"site_id": "STORE-001", "ip_address": "10.1.20.9", "mac_address": "00:11:22:33:44:99"}


def test_mtls_required_checks_nginx_verified_cn(client, agent_token, monkeypatch):
    monkeypatch.setattr(settings, "agent_mtls_required", True)
    auth = {"Authorization": f"Bearer {agent_token}"}
    post = lambda extra: client.post("/api/v1/ingest/passive", json=OBS, headers={**auth, **extra}).status_code
    assert post({}) == 403                                                       # no certificate
    assert post({"X-Agent-Cert-Verify": "FAILED:unknown ca", "X-Agent-Cert-CN": "STORE-001"}) == 403
    assert post({"X-Agent-Cert-Verify": "SUCCESS", "X-Agent-Cert-CN": "STORE-002"}) == 403   # another store's cert
    assert post({"X-Agent-Cert-Verify": "SUCCESS", "X-Agent-Cert-CN": "STORE-001"}) == 200


def test_mtls_off_keeps_token_only_mode(client, agent_token, monkeypatch):
    monkeypatch.setattr(settings, "agent_mtls_required", False)
    resp = client.post("/api/v1/ingest/passive", json=OBS, headers={"Authorization": f"Bearer {agent_token}"})
    assert resp.status_code == 200
