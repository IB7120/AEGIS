"""Admin CLI & the Celery task bodies (run directly, with fake HTTP & the test database)."""
import hashlib

import httpx
from sqlalchemy import select

from app import celery_app as tasks
from app import manage
from app.database import AdminUser, AgentToken, AuditEvent, FleetAlert
from app.threat_intel import feeds
from test_pipeline import _load_feeds, _server


def _cli(monkeypatch, session_factory, capsys, *argv, env=None):
    monkeypatch.setattr(manage, "get_sessionmaker", lambda: session_factory)
    for k, v in (env or {}).items():
        monkeypatch.setenv(k, v)
    code = manage.main(list(argv))
    return code, capsys.readouterr().out


def test_create_admin_rules(monkeypatch, session_factory, capsys):
    code, out = _cli(monkeypatch, session_factory, capsys, "create-admin", "ops2", env={"DCC_ADMIN_PASSWORD": "short"})
    assert code == 1 and "at least 14" in out
    code, out = _cli(monkeypatch, session_factory, capsys, "create-admin", "ops2",
                     env={"DCC_ADMIN_PASSWORD": "a-long-enough-passphrase"})
    assert code == 0 and "Created admin ops2" in out
    code, out = _cli(monkeypatch, session_factory, capsys, "create-admin", "ops2",
                     env={"DCC_ADMIN_PASSWORD": "a-long-enough-passphrase"})
    assert code == 1 and "already exists" in out
    with session_factory() as db:
        assert db.scalars(select(AdminUser.username)).all() == ["ops2"]
        assert db.scalars(select(AuditEvent.action)).all() == ["admin_created"]
    code, out = _cli(monkeypatch, session_factory, capsys, "admin-count")
    assert out.strip() == "1"


def test_agent_token_is_printed_once_stored_hashed_and_revocable(monkeypatch, session_factory, capsys):
    code, out = _cli(monkeypatch, session_factory, capsys, "create-agent-token", "STORE-042")
    token = out.strip().splitlines()[-1]
    with session_factory() as db:
        row = db.scalars(select(AgentToken)).one()
        assert row.site_id == "STORE-042" and token not in row.token_sha256
        assert row.token_sha256 == hashlib.sha256(token.encode()).hexdigest()
    code, out = _cli(monkeypatch, session_factory, capsys, "revoke-agent-tokens", "STORE-042")
    assert "Revoked 1 token(s)" in out
    with session_factory() as db:
        assert db.scalars(select(AgentToken.revoked)).one() is True


def test_unknown_command_prints_usage(monkeypatch, session_factory, capsys):
    code, out = _cli(monkeypatch, session_factory, capsys, "drop-everything", "now")
    assert code == 2 and "create-admin" in out
    code, out = _cli(monkeypatch, session_factory, capsys)
    assert code == 2


def test_check_llm_fails_cleanly_when_unconfigured(monkeypatch, session_factory, capsys):
    from app.ai_advisor import advisor
    monkeypatch.setattr(advisor.settings, "llm_project", "")
    monkeypatch.setattr(advisor.settings, "llm_provider", "vertex")
    code, out = _cli(monkeypatch, session_factory, capsys, "check-llm")
    assert code == 1 and "not configured" in out


def _intel_transport(kev_ids):
    def handler(request):
        url = str(request.url)
        if url.startswith(feeds.CISA_KEV_URL) or url.startswith(feeds.CISA_KEV_MIRROR):
            return httpx.Response(200, json={"vulnerabilities": [{"cveID": c, "dateAdded": "2026-12-15"} for c in kev_ids]})
        if url.startswith(feeds.FIRST_EPSS_URL):
            ids = request.url.params["cve"].split(",")
            return httpx.Response(200, json={"data": [{"cve": c, "epss": "0.91"} for c in ids]})
        return httpx.Response(200, json={})
    return lambda: httpx.Client(transport=httpx.MockTransport(handler))


def test_evaluate_task_end_to_end_then_kev_task_escalates(monkeypatch, session_factory):
    with session_factory() as db:
        _load_feeds(db)
        _server(db, site="STORE-001", mac="00:11:22:33:44:01")
        _server(db, site="STORE-002", mac="00:11:22:33:44:02")
        db.commit()
    monkeypatch.setattr(tasks, "_session", session_factory)
    monkeypatch.setattr(tasks, "_http", _intel_transport([]))
    first = tasks.evaluate_and_alert.run()
    assert first["open_findings"] > 0 and first["alert_changes"] >= 1
    assert tasks.evaluate_and_alert.run()["alert_changes"] == 0        # nothing new, nobody paged

    monkeypatch.setattr(tasks, "_http", _intel_transport(["CVE-2026-1111"]))
    kev = tasks.refresh_kev_and_realert.run()
    assert kev["alert_changes"] == 1
    with session_factory() as db:
        alert = db.scalars(select(FleetAlert).where(FleetAlert.cve_id == "CVE-2026-1111")).one()
        assert alert.in_cisa_kev and alert.affected_site_ids == ["STORE-001", "STORE-002"]
