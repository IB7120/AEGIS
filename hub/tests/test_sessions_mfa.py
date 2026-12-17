"""Security PR 3: server-side sessions, TOTP, smarter lockout, roles and the CSRF guard."""
import time

import pytest
from sqlalchemy import select

from app import manage
from app.auth import SESSION_COOKIE, hash_password, open_totp, totp_code
from app.database import AdminSession, AdminUser, AuditEvent
from tests.conftest import ADMIN_PASS, ADMIN_USER


def login(client, username=ADMIN_USER, password=ADMIN_PASS, ip=None, **kw):
    headers = {"X-Real-IP": ip} if ip else {}
    return client.post("/api/v1/auth/login", json={"username": username, "password": password, **kw},
                       headers=headers)


def cli(monkeypatch, session_factory, capsys, *argv, env=None):
    monkeypatch.setattr(manage, "get_sessionmaker", lambda: session_factory)
    for k, v in (env or {}).items():
        monkeypatch.setenv(k, v)
    return manage.main(list(argv)), capsys.readouterr().out


# --- Sessions --------------------------------------------------------------------

def test_logout_kills_a_copied_cookie(admin):
    stolen = admin.cookies.get(SESSION_COOKIE)
    admin.post("/api/v1/auth/logout")
    admin.cookies.set(SESSION_COOKIE, stolen)
    assert admin.get("/api/v1/assets").status_code == 401


def test_cookie_holds_a_random_token_not_the_username(admin):
    token = admin.cookies.get(SESSION_COOKIE)
    assert ADMIN_USER not in token and len(token) >= 40
    with admin.session_factory() as db:
        row = db.scalars(select(AdminSession)).one()
    assert row.token_sha256 != token and row.username == ADMIN_USER


def test_idle_session_ends(admin, monkeypatch):
    from datetime import datetime, timedelta, timezone
    import app.auth as auth
    later = datetime.now(timezone.utc) + timedelta(minutes=61)
    monkeypatch.setattr(auth, "_now", lambda: later)
    assert admin.get("/api/v1/assets").status_code == 401


@pytest.mark.parametrize("argv", [("disable-admin", ADMIN_USER), ("revoke-sessions", ADMIN_USER),
                                  ("set-role", ADMIN_USER, "viewer")])
def test_cli_changes_end_sessions(admin, monkeypatch, capsys, argv):
    code, _ = cli(monkeypatch, admin.session_factory, capsys, *argv)
    assert code == 0
    assert admin.get("/api/v1/assets").status_code == 401


def test_password_change_ends_sessions(admin, monkeypatch, capsys):
    code, out = cli(monkeypatch, admin.session_factory, capsys, "set-password", ADMIN_USER,
                    env={"DCC_ADMIN_PASSWORD": "a-brand-new-long-passphrase"})
    assert code == 0 and "ended 1 session" in out
    assert admin.get("/api/v1/assets").status_code == 401
    assert login(admin, password="a-brand-new-long-passphrase").status_code == 200


# --- TOTP ------------------------------------------------------------------------

def test_totp_matches_rfc6238_vector():
    # RFC 6238 appendix B, SHA-1 seed "12345678901234567890", T = 59 s -> 94287082 (8 digits)
    import base64
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp_code(secret, 59 // 30) == "287082"


def test_mfa_login_flow_and_replay(client, monkeypatch, capsys):
    code, out = cli(monkeypatch, client.session_factory, capsys, "enable-mfa", ADMIN_USER)
    assert code == 0 and "otpauth://totp/AEGIS:secops?secret=" in out
    with client.session_factory() as db:
        user = db.scalars(select(AdminUser)).one()
        secret = open_totp(user.totp_secret)
        assert secret in out and secret not in user.totp_secret   # stored encrypted
    r = login(client)
    assert r.status_code == 401 and r.json()["detail"] == "mfa_required"
    assert login(client, otp="000000").status_code == 401
    good = totp_code(secret, int(time.time() // 30))
    assert login(client, otp=good).status_code == 200
    # The same code can't log in a second time
    assert login(client, otp=good).status_code == 401
    with client.session_factory() as db:
        reasons = [e.detail.get("reason") for e in db.scalars(select(AuditEvent).where(
            AuditEvent.action == "login_failed")).all()]
    assert reasons == ["totp", "totp"]


def test_require_mfa_refuses_unenrolled_users(client, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "require_mfa", True)
    r = login(client)
    assert r.status_code == 403 and "enable-mfa" in r.json()["detail"]


# --- Lockout ---------------------------------------------------------------------

def test_attacker_ip_cannot_lock_out_the_real_admin(client):
    for _ in range(5):
        assert login(client, password="wrong", ip="203.0.113.9").status_code == 401
    assert login(client, password="wrong", ip="203.0.113.9").status_code == 429
    # The admin, from their own desk, still gets in
    assert login(client, ip="10.0.5.20").status_code == 200


def test_many_ips_guessing_one_user_locks_it(client):
    for n in range(25):
        login(client, password="wrong", ip=f"198.51.100.{n}")
    assert login(client, ip="10.0.5.20").status_code == 429


def test_one_ip_spraying_usernames_is_locked(client, monkeypatch):
    # The hub's own lockout, on its own. Attack watch would block this IP first (test_attackwatch.py).
    monkeypatch.setattr("app.config.settings.attack_watch_enabled", False)
    for n in range(20):
        login(client, username=f"user{n}", password="wrong", ip="203.0.113.50")
    assert login(client, ip="203.0.113.50").status_code == 429
    assert login(client, ip="10.0.5.20").status_code == 200


def test_unknown_user_costs_a_full_password_check(client, monkeypatch):
    import app.auth as auth
    calls = []
    real = auth.hashlib.scrypt
    monkeypatch.setattr(auth.hashlib, "scrypt", lambda *a, **k: calls.append(1) or real(*a, **k))
    login(client, username="nobody", password="x")
    assert calls == [1]


# --- Roles -----------------------------------------------------------------------

@pytest.fixture()
def as_role(client):
    def make(role):
        with client.session_factory() as db:
            db.add(AdminUser(username=f"u-{role}", password_hash=hash_password("a-long-enough-passphrase"), role=role))
            db.commit()
        assert login(client, username=f"u-{role}", password="a-long-enough-passphrase").status_code == 200
        return client
    return make


def test_viewer_reads_but_cannot_change(as_role):
    c = as_role("viewer")
    assert c.get("/api/v1/alerts").status_code == 200
    assert c.post("/api/v1/gatekeeper/bulk-approve",
                  json={"asset_ids": [1], "assigned_role": "Store Router"}).status_code == 403
    assert c.post("/api/v1/quarantine", json={"asset_id": 1, "reason": "test"}).status_code == 403
    assert c.get("/api/v1/compliance/pci-exception-log").status_code == 403


def test_analyst_cannot_approve_or_release_quarantine(as_role):
    c = as_role("analyst")
    assert c.post("/api/v1/gatekeeper/bulk-approve",
                  json={"asset_ids": [1], "assigned_role": "Store Router"}).status_code == 200
    for action in ("approve", "reject", "release"):
        assert c.post(f"/api/v1/quarantine/1/{action}").status_code == 403
    assert c.get("/api/v1/audit").status_code == 403


# --- CSRF guard & API surface -----------------------------------------------------

def test_writes_need_the_header(admin):
    del admin.headers["X-Requested-With"]
    r = admin.post("/api/v1/alerts/1/status", json={"status": "ACKNOWLEDGED"})
    assert r.status_code == 403 and "X-Requested-With" in r.json()["detail"]
    assert admin.get("/api/v1/alerts").status_code == 200     # reads don't


def test_cross_origin_write_refused(admin):
    r = admin.post("/api/v1/quarantine/1/approve", headers={"Origin": "https://intranet.retail.local"})
    assert r.status_code == 403 and "Cross-origin" in r.json()["detail"]
    r = admin.post("/api/v1/quarantine/1/approve", headers={"Origin": "https://testserver:3000"})
    assert r.status_code == 404      # same host: passes the guard, then no such request


def test_agent_ingest_needs_no_csrf_header(client, agent_token):
    del client.headers["X-Requested-With"]
    r = client.post("/api/v1/ingest/passive", headers={"Authorization": f"Bearer {agent_token}"},
                    json={"site_id": "STORE-001", "ip_address": "10.1.1.1", "mac_address": "00:11:22:33:44:55"})
    assert r.status_code == 200


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_api_docs_are_off(client, path):
    assert client.get(path).status_code == 404
