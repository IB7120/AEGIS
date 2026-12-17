"""Security PR 5: the audit log is hash-chained, checkable and can be copied to syslog."""
import json
import logging

from sqlalchemy import select, update

from app import manage
from app.database import GENESIS_HASH, AuditEvent, audit, verify_audit_chain


def _events(session_factory, n=5):
    with session_factory() as db:
        for i in range(n):
            audit(db, "secops", "alert_status", target=str(i), client_ip="10.0.5.20", old="NEW", new="ACKNOWLEDGED")
        db.commit()


def test_chain_links_every_row(session_factory):
    _events(session_factory)
    with session_factory() as db:
        rows = db.scalars(select(AuditEvent).order_by(AuditEvent.id)).all()
        assert rows[0].prev_hash == GENESIS_HASH
        assert all(b.prev_hash == a.row_hash for a, b in zip(rows, rows[1:]))
        assert verify_audit_chain(db) == (5, None)


def test_edit_is_detected(session_factory):
    _events(session_factory)
    with session_factory() as db:
        db.execute(update(AuditEvent).where(AuditEvent.id == 3).values(actor="someone-else"))
        db.commit()
        assert verify_audit_chain(db)[1] == 3


def test_delete_is_detected(session_factory):
    _events(session_factory)
    with session_factory() as db:
        db.delete(db.get(AuditEvent, 2))
        db.commit()
        assert verify_audit_chain(db)[1] == 3


def test_cli_reports_tampering(session_factory, monkeypatch, capsys):
    _events(session_factory)
    monkeypatch.setattr(manage, "get_sessionmaker", lambda: session_factory)
    assert manage.main(["verify-audit"]) == 0 and "unbroken" in capsys.readouterr().out
    with session_factory() as db:
        db.execute(update(AuditEvent).where(AuditEvent.id == 4).values(detail={"new": "RESOLVED"}))
        db.commit()
    assert manage.main(["verify-audit"]) == 3 and "event id 4" in capsys.readouterr().out


def test_login_events_chain_too(admin):
    with admin.session_factory() as db:
        assert verify_audit_chain(db) == (1, None)     # the fixture's login_ok


def test_each_event_goes_to_the_audit_logger(session_factory, caplog):
    with caplog.at_level(logging.INFO, logger="aegis.audit"):
        _events(session_factory, 1)
    line = json.loads(caplog.records[-1].getMessage())
    assert line["action"] == "alert_status" and len(line["hash"]) == 64
