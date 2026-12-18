"""Meraki firmware sync, CPE matching and approve-before-quarantine."""
import httpx
import pytest
from sqlalchemy import select

from app import demo
from app.config import settings
from app.database import (Advisory, ApprovalStatus, Asset, AuditEvent, Finding, MerakiNetwork,
                          QuarantineRequest, QuarantineStatus)
from app.meraki import service
from app.meraki.client import MerakiClient
from app.pipeline import match_asset, scannable_assets


@pytest.mark.parametrize("ptype,fw,cpe", [
    ("wireless", "wireless-29-5-1", "cpe:2.3:o:cisco:meraki_mr_firmware:29.5.1:*:*:*:*:*:*:*"),
    ("switch", "switch-16-4", "cpe:2.3:o:cisco:meraki_ms_firmware:16.4:*:*:*:*:*:*:*"),
    ("appliance", "MX 18.107.2", "cpe:2.3:o:cisco:meraki_mx_firmware:18.107.2:*:*:*:*:*:*:*"),
    ("appliance", "Not running configured version", None),
    ("unknownType", "x-1-2", None),
])
def test_firmware_cpe(ptype, fw, cpe):
    assert service.firmware_cpe(ptype, fw) == cpe


class FakeMeraki:
    """Answers the Dashboard API calls with canned data and records every request."""
    def __init__(self):
        self.calls = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append((request.method, request.url.path, request.content))
        assert request.headers["authorization"] == "Bearer k"
        path = request.url.path
        if path.endswith("/networks"):
            return httpx.Response(200, json=[{"id": "N_1", "name": "STORE-042"}])
        if path.endswith("/devices"):
            if request.url.params.get("startingAfter"):
                return httpx.Response(200, json=[{"networkId": "N_1", "mac": "9c:e3:30:00:00:02",
                                                  "productType": "wireless", "firmware": "wireless-29-5-1",
                                                  "model": "MR36", "name": "ap-1", "lanIp": "10.42.1.2"}])
            nxt = str(request.url.copy_merge_params({"startingAfter": "x"}))
            return httpx.Response(200, headers={"Link": f'<{nxt}>; rel=next'},
                                  json=[{"networkId": "N_1", "mac": "9c:e3:30:00:00:01", "productType": "appliance",
                                         "firmware": "MX 18.107.2", "model": "MX67", "name": "mx-1",
                                         "lanIp": "10.42.1.1"}])
        if path.endswith("/devices/availabilities"):
            return httpx.Response(200, json=[{"mac": "9c:e3:30:00:00:01", "network": {"id": "N_1"},
                                              "productType": "appliance", "serial": "Q-1", "status": "online"},
                                             {"mac": "9c:e3:30:00:00:02", "network": {"id": "N_1"},
                                              "productType": "wireless", "serial": "Q-2", "status": "offline"}])
        if "/clients/" in path and path.endswith("/policy"):
            return httpx.Response(200, json={"devicePolicy": "Blocked"})
        return httpx.Response(404)

    def client(self):
        return MerakiClient("k", http=httpx.Client(transport=httpx.MockTransport(self.handler)))


def test_sync_pages_upserts_and_matches(session_factory):
    fake = FakeMeraki()
    with session_factory() as db:
        db.add(Advisory(source="nvd", advisory_id="T-1", cve_ids=["CVE-2024-20498"], ecosystem="cpe",
                        package="cisco:meraki_mx_firmware", scheme="generic", introduced="16.2", fixed="18.211.4"))
        r = service.sync_devices(db, fake.client(), "O_1")
        assert r == {"networks": 1, "added": 2, "updated": 0, "skipped": 0, "status_updated": 2}
        assert service.sync_devices(db, fake.client(), "O_1")["updated"] == 2
        mx = db.scalars(select(Asset).where(Asset.hostname == "mx-1")).one()
        assert mx.site_id == "STORE-042" and mx.status == ApprovalStatus.APPROVED
        assert mx.mac_address == "9C:E3:30:00:00:01" and mx.os_family == "Cisco Meraki MX67"
        assert mx.device_status == "online"
        assert db.scalars(select(Asset).where(Asset.hostname == "ap-1")).one().device_status == "offline"
        assert [m.cve_id for m in match_asset(db, mx)] == ["CVE-2024-20498"]
        # Never handed to nmap/SSH: a scan would overwrite the firmware CPE
        assert mx not in scannable_assets(db)
        assert db.get(MerakiNetwork, "N_1").site_id == "STORE-042"


def test_quarantine_waits_for_approval_then_calls_meraki(session_factory):
    fake = FakeMeraki()
    with session_factory() as db:
        db.add(MerakiNetwork(network_id="N_1", org_id="O", name="STORE-042", site_id="STORE-042"))
        a = Asset(site_id="STORE-042", mac_address="AA:BB:CC:00:00:01", ip_address="10.42.20.5",
                  status=ApprovalStatus.APPROVED)
        db.add(a)
        db.flush()
        req = service.request_quarantine(db, a, "test", "secops")
        assert req.status == QuarantineStatus.PENDING and fake.calls == []
        # A second request for the same device returns the open one
        assert service.request_quarantine(db, a, "again", "secops").id == req.id
        service.approve(db, req, "secops", client=fake.client())
        assert req.status == QuarantineStatus.APPLIED and req.network_id == "N_1"
        method, path, body = fake.calls[-1]
        assert method == "PUT" and path == "/api/v1/networks/N_1/clients/aa:bb:cc:00:00:01/policy"
        assert b'"devicePolicy":"Blocked"' in body.replace(b" ", b"")
        with pytest.raises(ValueError):
            service.approve(db, req, "secops", client=fake.client())
        service.release(db, req, "secops", client=fake.client())
        assert req.status == QuarantineStatus.RELEASED and b"Normal" in fake.calls[-1][2]
        actions = [e.action for e in db.scalars(select(AuditEvent)).all()]
        assert actions == ["quarantine_requested", "quarantine_approved", "quarantine_released"]


def test_approve_without_network_fails_cleanly(session_factory):
    with session_factory() as db:
        a = Asset(site_id="STORE-9", mac_address="AA:BB:CC:00:00:09", ip_address="10.9.0.1",
                  status=ApprovalStatus.APPROVED)
        db.add(a)
        db.flush()
        req = service.approve(db, service.request_quarantine(db, a, "x", "secops"), "secops",
                              client=FakeMeraki().client())
        assert req.status == QuarantineStatus.FAILED and "no Meraki network" in req.result


def test_group_policy_setting(session_factory, monkeypatch):
    monkeypatch.setattr(settings, "meraki_quarantine_group_policy_id", "105")
    fake = FakeMeraki()
    with session_factory() as db:
        db.add(MerakiNetwork(network_id="N_1", org_id="O", name="S", site_id="S"))
        a = Asset(site_id="S", mac_address="AA:BB:CC:00:00:02", ip_address="10.0.0.2",
                  status=ApprovalStatus.APPROVED)
        db.add(a)
        db.flush()
        req = service.approve(db, service.request_quarantine(db, a, "x", "u"), "u", client=fake.client())
        assert req.policy == "Group policy 105"
        assert b'"groupPolicyId":"105"' in fake.calls[-1][2].replace(b" ", b"")


def test_demo_meraki_and_quarantine_api(admin):
    with admin.session_factory() as db:
        demo.seed(db)
        mx_findings = db.scalars(select(Finding).where(Finding.package_or_cpe.like("%meraki_mx%"))).all()
        # stores 1 and 2 run MX 18.107.2; store 3 runs 19.1.4 and is clean
        assert len({f.asset_id for f in mx_findings}) == 2
    pending = admin.get("/api/v1/quarantine", params={"status": "PENDING"}).json()
    assert len(pending) == 3 and all(p["requested_by"] == "aegis-auto" and p["trigger"] == "kev" for p in pending)
    r = admin.post(f"/api/v1/quarantine/{pending[0]['id']}/approve")
    assert r.status_code == 200 and r.json()["status"] == "APPLIED"
    assert "no Meraki call" in r.json()["result"]
    assert admin.post(f"/api/v1/quarantine/{pending[0]['id']}/approve").status_code == 409
    assert admin.post(f"/api/v1/quarantine/{pending[1]['id']}/reject").json()["status"] == "REJECTED"
    # Meraki gear itself can't be quarantined through client policy
    mx = admin.get("/api/v1/assets", params={"q": "mx-001"}).json()[0]
    assert admin.post("/api/v1/quarantine", json={"asset_id": mx["id"], "reason": "test"}).status_code == 400
    with admin.session_factory() as db:
        demo.clear(db)
        assert not db.scalars(select(QuarantineRequest)).first()


def test_quarantine_needs_login(client):
    assert client.get("/api/v1/quarantine").status_code == 401
    assert client.post("/api/v1/quarantine/1/approve").status_code == 401


# --- Automatic quarantine -----------------------------------------------------
from datetime import datetime, timedelta, timezone

from app.database import AssetRole


def _phone(db, site="STORE-042", n=1, vlan=20, minutes_ago=30):
    a = Asset(site_id=site, mac_address=f"8C:85:90:00:00:{n:02X}", ip_address=f"10.42.20.{50 + n}",
              vlan_id=vlan, status=ApprovalStatus.PENDING_APPROVAL, hostname=f"iPhone-{n}",
              mdns_services=["_companion-link._tcp.local"],
              first_seen=datetime.now(timezone.utc) - timedelta(minutes=minutes_ago),
              last_seen=datetime.now(timezone.utc))
    db.add(a)
    db.flush()
    return a


@pytest.fixture()
def auto(monkeypatch):
    def set_mode(mode, **kw):
        monkeypatch.setattr(settings, "quarantine_auto_mode", mode)
        monkeypatch.setattr(settings, "quarantine_rogue_vlans", [20])
        for k, v in kw.items():
            monkeypatch.setattr(settings, k, v)
    return set_mode


def test_live_blocks_unapproved_phone_on_business_vlan(session_factory, auto):
    auto("live", meraki_guest_group_policy_id="200")
    fake = FakeMeraki()
    with session_factory() as db:
        db.add(MerakiNetwork(network_id="N_1", org_id="O", name="STORE-042", site_id="STORE-042"))
        phone = _phone(db)
        _phone(db, n=2, vlan=40)          # guest VLAN: left alone
        out = service.run_auto_quarantine(db, client=fake.client())
        assert out["blocked"] == 1 and out["events"][0][0] == "urgent"
        req = db.scalars(select(QuarantineRequest)).one()
        assert req.asset_id == phone.id and req.status == QuarantineStatus.APPLIED
        assert req.requested_by == "aegis-auto" and req.trigger == "rogue"
        # Phones go to the guest policy, not a hard block
        assert req.policy == "Group policy 200 (guest)" and b'"groupPolicyId":"200"' in fake.calls[-1][2].replace(b" ", b"")
        # Next sweep doesn't repeat it
        assert service.run_auto_quarantine(db, client=fake.client())["blocked"] == 0


def test_dry_run_sends_nothing(session_factory, auto):
    auto("dry_run")
    fake = FakeMeraki()
    with session_factory() as db:
        _phone(db)
        out = service.run_auto_quarantine(db, client=fake.client())
        assert out["dry_run"] == 1 and fake.calls == []
        req = db.scalars(select(QuarantineRequest)).one()
        assert req.status == QuarantineStatus.DRY_RUN and "would have" in req.result
        assert service.run_auto_quarantine(db, client=fake.client())["dry_run"] == 0


def test_payment_terminal_and_pos_never_blocked_automatically(session_factory, auto):
    auto("live")
    fake = FakeMeraki()
    with session_factory() as db:
        term = Asset(site_id="S", mac_address="A4:60:11:2B:07:02", ip_address="10.1.20.9", vlan_id=20,
                     hostname="VX820-LANE3", status=ApprovalStatus.PENDING_APPROVAL,
                     first_seen=datetime.now(timezone.utc) - timedelta(hours=1), last_seen=datetime.now(timezone.utc))
        db.add(term)
        db.flush()
        assert service.protected_reason(term) is not None
        pos = Asset(site_id="S", mac_address="B8:CA:3A:00:00:01", ip_address="10.1.20.5",
                    role=AssetRole.POS_BOH, status=ApprovalStatus.APPROVED)
        db.add(pos)
        db.flush()
        assert "protected role" in service.protected_reason(pos)
        out = service.run_auto_quarantine(db, client=fake.client())
        assert out["blocked"] == 0 and out["proposed"] == 1 and fake.calls == []
        req = db.scalars(select(QuarantineRequest)).one()
        assert req.status == QuarantineStatus.PENDING and "Not blocked automatically" in req.reason
        assert out["events"][0][1].startswith("[APPROVAL NEEDED]")


def test_store_limit_falls_back_to_approval(session_factory, auto):
    auto("live", quarantine_auto_rogue_store_daily_max=2)
    fake = FakeMeraki()
    with session_factory() as db:
        db.add(MerakiNetwork(network_id="N_1", org_id="O", name="STORE-042", site_id="STORE-042"))
        for n in range(1, 5):
            _phone(db, n=n)
        out = service.run_auto_quarantine(db, client=fake.client())
        assert out["blocked"] == 2 and out["proposed"] == 2
        assert "store limit" in out["events"][-1][1]


def test_released_or_rejected_device_is_not_blocked_again(session_factory, auto):
    auto("live")
    fake = FakeMeraki()
    with session_factory() as db:
        db.add(MerakiNetwork(network_id="N_1", org_id="O", name="STORE-042", site_id="STORE-042"))
        _phone(db)
        service.run_auto_quarantine(db, client=fake.client())
        req = db.scalars(select(QuarantineRequest)).one()
        service.release(db, req, "secops", client=fake.client())
        assert service.run_auto_quarantine(db, client=fake.client())["blocked"] == 0


def test_mode_off_only_proposes(session_factory, auto):
    auto("off")
    with session_factory() as db:
        _phone(db)
        out = service.run_auto_quarantine(db, client=FakeMeraki().client())
        assert out["proposed"] == 1 and out["events"] == []
