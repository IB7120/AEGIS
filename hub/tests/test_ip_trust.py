"""Security PR 1: agent input validation, confirmed IP moves, and quarantine evidence rules.

The attack these cover: someone on a store LAN spoofs an approved PC's MAC at an IP they
own, serves a fake vulnerable banner, & waits for AEGIS to quarantine the real PC.
"""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app import main
from app.config import settings
from app.database import (ApprovalStatus, Asset, AssetRole, AuditEvent, CveIntel, Finding, FindingStatus,
                          MerakiNetwork, QuarantineRequest, QuarantineStatus)
from app.meraki import service
from app.scanner.auth_readonly import csv_safe, generate_pci_exception_log_csv
from tests.test_meraki import FakeMeraki


@pytest.fixture()
def agent(admin, agent_token):
    """Logged-in admin client that also carries STORE-001's agent token."""
    admin.headers["Authorization"] = f"Bearer {agent_token}"
    return admin


def post(agent, **kw):
    body = {"site_id": "STORE-001", "ip_address": "10.10.1.50", "mac_address": "00:1a:2b:3c:4d:5e", **kw}
    return agent.post("/api/v1/ingest/passive", json=body)


# --- Input validation ---------------------------------------------------------

@pytest.mark.parametrize("field,value", [
    ("ip_address", "10.0.0.1 -iL /etc/passwd"),     # would have been nmap arguments
    ("ip_address", "10.0.0.0/8"),
    ("ip_address", "=HYPERLINK(\"x\")"),
    ("mac_address", "00:1a:2b:3c:4d"),
    ("mac_address", "00:1a:2b:3c:4d:zz"),
    ("mac_address", "00:1a-2b:3c:4d:5e"),
    ("site_id", "STORE 001"),
    ("site_id", "../etc"),
    ("hostname", "a" * 254),
    ("vlan_id", 5000),
    ("mdns_services", [f"_s{i}._tcp.local" for i in range(33)]),
])
def test_bad_fields_are_refused(agent, field, value):
    assert post(agent, **{field: value}).status_code == 422


def test_fields_are_normalised(agent):
    assert post(agent, mac_address="00-1a-2b-3c-4d-5e", ip_address="FE80::0001",
                hostname="till\n[QUARANTINED] fake\u202e line", mdns_services=["_ipp._tcp\u200b.local", "\x07"]).status_code == 200
    with agent.session_factory() as db:
        a = db.scalars(select(Asset)).one()
    assert a.mac_address == "00:1A:2B:3C:4D:5E"
    assert a.ip_address == "fe80::1"
    assert a.hostname == "till[QUARANTINED] fake line"
    assert a.mdns_services == ["_ipp._tcp.local"]


def test_new_device_flood_is_cut_off(agent, monkeypatch):
    monkeypatch.setattr(settings, "ingest_new_devices_per_site_hour", 3)
    for n in range(3):
        assert post(agent, mac_address=f"00:1a:2b:3c:4d:{n:02x}").status_code == 200
    assert post(agent, mac_address="00:1a:2b:3c:4d:99").status_code == 429
    # Devices it already knows still report
    assert post(agent, mac_address="00:1a:2b:3c:4d:00", hostname="pc-1").status_code == 200


def test_csv_cells_cannot_become_formulas():
    assert csv_safe("=1+1") == "'=1+1" and csv_safe("@SUM(A1)") == "'@SUM(A1)"
    assert csv_safe("-2") == "'-2" and csv_safe("10.1.1.1") == "10.1.1.1" and csv_safe(None) == ""
    a = Asset(site_id="S", ip_address="+cmd", mac_address="00:11:22:33:44:55", role=AssetRole.UNKNOWN,
              status=ApprovalStatus.PENDING_APPROVAL)
    assert ",'+cmd," in generate_pci_exception_log_csv([a])


# --- IP moves on approved devices -----------------------------------------------

def _approve(agent):
    asset_id = post(agent).json()["asset_id"]
    r = agent.post("/api/v1/gatekeeper/bulk-approve",
                   json={"asset_ids": [asset_id], "assigned_role": AssetRole.WORKSTATION.value})
    assert r.json()["approved_count"] == 1
    return asset_id


def _asset(agent, asset_id):
    with agent.session_factory() as db:
        return db.get(Asset, asset_id)


def _age_pending(agent, asset_id, minutes):
    with agent.session_factory() as db:
        a = db.get(Asset, asset_id)
        a.pending_ip_since = datetime.now(timezone.utc) - timedelta(minutes=minutes)
        if a.ip_seen_at is not None:
            a.ip_seen_at = a.pending_ip_since - timedelta(minutes=1)
        db.commit()


def test_pending_device_ip_updates_at_once(agent):
    post(agent)
    post(agent, ip_address="10.10.1.77")
    with agent.session_factory() as db:
        assert db.scalars(select(Asset)).one().ip_address == "10.10.1.77"


def test_spoofed_ip_does_not_move_scan_target(agent):
    asset_id = _approve(agent)
    post(agent, ip_address="10.10.1.66")          # attacker claims the PC's MAC
    a = _asset(agent, asset_id)
    assert a.ip_address == "10.10.1.50" and a.pending_ip == "10.10.1.66"
    post(agent, ip_address="10.10.1.66")          # again, but too soon
    assert _asset(agent, asset_id).ip_address == "10.10.1.50"


def test_mac_on_two_ips_is_a_conflict(agent, monkeypatch):
    queued = []
    monkeypatch.setattr(main, "_queue_ip_conflict_alert", lambda a, old, new: queued.append((old, new)))
    asset_id = _approve(agent)
    post(agent, ip_address="10.10.1.66")
    post(agent)                                   # the real PC is still answering on its own IP
    a = _asset(agent, asset_id)
    assert a.ip_address == "10.10.1.50" and a.pending_ip is None and a.ip_conflict_at is not None
    assert queued == [("10.10.1.50", "10.10.1.66")]
    # A long fight raises one alert, not one per packet
    post(agent, ip_address="10.10.1.66")
    post(agent)
    assert len(queued) == 1
    with agent.session_factory() as db:
        assert db.scalars(select(AuditEvent).where(AuditEvent.action == "asset_ip_conflict")).one().actor == "agent:STORE-001"


def test_real_move_is_accepted_after_confirmation(agent):
    asset_id = _approve(agent)
    post(agent, ip_address="10.10.1.80")
    _age_pending(agent, asset_id, settings.ip_move_confirm_minutes + 1)
    post(agent, ip_address="10.10.1.80")
    a = _asset(agent, asset_id)
    assert a.ip_address == "10.10.1.80" and a.ip_changed_at is not None and a.pending_ip is None
    with agent.session_factory() as db:
        ev = db.scalars(select(AuditEvent).where(AuditEvent.action == "asset_ip_moved")).one()
    assert ev.detail["old_ip"] == "10.10.1.50" and ev.detail["new_ip"] == "10.10.1.80"


# --- Automatic quarantine evidence -----------------------------------------------

@pytest.fixture()
def live(monkeypatch):
    monkeypatch.setattr(settings, "quarantine_auto_mode", "live")
    monkeypatch.setattr(settings, "quarantine_rogue_vlans", [20])


def _kev_pc(db, package: str, banner: list[str] | None = None, **kw):
    db.add(MerakiNetwork(network_id="N_1", org_id="O", name="STORE-042", site_id="STORE-042"))
    a = Asset(site_id="STORE-042", mac_address="00:50:56:00:00:01", ip_address="10.42.30.5",
              role=AssetRole.WORKSTATION, status=ApprovalStatus.APPROVED, banner_cpes=banner or [], **kw)
    db.add(a)
    db.add(CveIntel(cve_id="CVE-2021-41773", in_kev=True))
    db.flush()
    db.add(Finding(asset_id=a.id, cve_id="CVE-2021-41773", package_or_cpe=package, installed_version="2.4.49",
                   status=FindingStatus.OPEN))
    db.flush()
    return a


APACHE = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"


def test_banner_only_kev_waits_for_admin(session_factory, live):
    fake = FakeMeraki()
    with session_factory() as db:
        _kev_pc(db, APACHE, banner=["cpe:/a:apache:http_server:2.4.49"])
        out = service.run_auto_quarantine(db, client=fake.client())
        assert out["blocked"] == 0 and out["proposed"] == 1 and fake.calls == []
        req = db.scalars(select(QuarantineRequest)).one()
        assert req.status == QuarantineStatus.PENDING and "service banner" in req.reason


def test_package_kev_is_blocked(session_factory, live):
    fake = FakeMeraki()
    with session_factory() as db:
        _kev_pc(db, "apache2")
        out = service.run_auto_quarantine(db, client=fake.client())
        assert out["blocked"] == 1 and len(fake.calls) == 1


@pytest.mark.parametrize("field", ["ip_changed_at", "ip_conflict_at"])
def test_recent_ip_move_waits_for_admin(session_factory, live, field):
    fake = FakeMeraki()
    with session_factory() as db:
        _kev_pc(db, "apache2", **{field: datetime.now(timezone.utc) - timedelta(hours=2)})
        out = service.run_auto_quarantine(db, client=fake.client())
        assert out["blocked"] == 0 and fake.calls == []
        assert "spoofer" in db.scalars(select(QuarantineRequest)).one().reason


def test_hostname_never_protects(session_factory, live, monkeypatch):
    # An old .env may still list the hostname class; it must not count
    monkeypatch.setattr(settings, "quarantine_protected_classes", ["Payment terminal", "POS device (from hostname)"])
    fake = FakeMeraki()
    with session_factory() as db:
        db.add(MerakiNetwork(network_id="N_1", org_id="O", name="STORE-042", site_id="STORE-042"))
        rogue = Asset(site_id="STORE-042", mac_address="00:50:56:00:00:09", ip_address="10.42.20.9", vlan_id=20,
                      hostname="TILL-03", status=ApprovalStatus.PENDING_APPROVAL,
                      first_seen=datetime.now(timezone.utc) - timedelta(minutes=30),
                      last_seen=datetime.now(timezone.utc))
        db.add(rogue)
        db.flush()
        assert service.protected_reason(rogue) is None
        out = service.run_auto_quarantine(db, client=fake.client())
        assert out["blocked"] == 1


def test_junk_rogues_do_not_spend_the_kev_budget(session_factory, live, monkeypatch):
    monkeypatch.setattr(settings, "quarantine_auto_store_daily_max", 1)
    monkeypatch.setattr(settings, "quarantine_auto_rogue_store_daily_max", 2)
    fake = FakeMeraki()
    with session_factory() as db:
        _kev_pc(db, "apache2")
        for n in range(3):
            db.add(Asset(site_id="STORE-042", mac_address=f"00:50:56:00:01:{n:02X}", ip_address=f"10.42.20.{n + 10}",
                         vlan_id=20, status=ApprovalStatus.PENDING_APPROVAL,
                         first_seen=datetime.now(timezone.utc) - timedelta(minutes=30),
                         last_seen=datetime.now(timezone.utc)))
        db.flush()
        out = service.run_auto_quarantine(db, client=fake.client())
        # 1 KEV + 2 rogue blocked; the third rogue waits & pages
        assert out["blocked"] == 3 and out["proposed"] == 1
        assert "automatic rogue blocks" in out["events"][-1][1]


def test_scan_records_which_cpes_came_from_banners(session_factory):
    from app.pipeline import scan_asset

    class Router:
        cpes = ["cpe:2.3:o:cisco:ios:15.2:*:*:*:*:*:*:*"]
        description = "Cisco IOS"

    with session_factory() as db:
        a = Asset(site_id="S", mac_address="00:11:22:33:44:55", ip_address="10.0.0.1", role=AssetRole.STORE_ROUTER,
                  status=ApprovalStatus.APPROVED, open_ports=[{"port": 161}])
        db.add(a)
        db.flush()
        nmap = lambda *_: {"open_ports": [], "cpes": ["cpe:/o:cisco:ios:15.2", "cpe:/a:openbsd:openssh:7.4"]}
        scan_asset(db, a, vault=object(), nmap_runner=nmap, router_runner=lambda *_: Router())
        assert [c for c in a.banner_cpes if "openssh" in c] and not [c for c in a.banner_cpes if ":ios:" in c]
        assert len(a.cpes) == 2
