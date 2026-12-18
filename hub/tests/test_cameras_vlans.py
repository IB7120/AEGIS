"""Cameras (inventory, health, Overwatch checks) and approval-gated VLAN changes."""
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app import cameras, demo
from app.config import settings
from app.database import (ApprovalStatus, Asset, AssetRole, AuditEvent, MerakiNetwork, VlanChange)
from app.gatekeeper.profile import device_class, vendor_for
from app.meraki import vlan
from app.meraki.client import MerakiClient
from app.overwatch.priorities import ranked
from app.scanner.auth_readonly import PCI_CANNOT_ACCEPT, pci_status


# --- Cameras ------------------------------------------------------------------------

@pytest.mark.parametrize("mac", ["0C:75:D2:00:00:01", "74:C9:29:00:00:01", "B8:A4:4F:00:00:01"])
def test_camera_vendors_are_recognised(mac):
    assert device_class(mac, vendor_for(mac), None, None, None) == "IP camera"


def test_demo_cameras_inventory_and_summary(session_factory):
    with session_factory() as db:
        demo.seed(db)
        rows = cameras.camera_rows(db)
        by = {r["hostname"]: r for r in rows}
        # 3 per store, plus the unapproved Dahua on store 2's staff VLAN
        assert len(rows) == 10
        assert by["mv-002-entrance"]["health"] == "offline" and by["mv-002-entrance"]["health_source"] == "meraki"
        assert by["mv-001-entrance"]["source"] == "meraki" and by["mv-001-entrance"]["make"] == "MV13"
        assert by["cam-003-stockroom"]["health"] == "offline" and by["cam-003-stockroom"]["health_source"] == "agent"
        assert by["cam-001-stockroom"]["wrong_vlan"] and by["cam-001-stockroom"]["camera_vlans"] == [50]
        # The old Hikvision firmware matches the exploited web-server bug
        assert by["cam-001-stockroom"]["kev_findings"] == 1
        assert by["cam-002-stockroom"]["kev_findings"] == 0
        assert by["IPC-HDW2431"]["approval"] == "PENDING_APPROVAL" and by["IPC-HDW2431"]["wrong_vlan"]
        s = cameras.summary(rows)
        assert s == {"total": 10, "online": 8, "offline": 2, "wrong_vlan": 2, "with_kev": 1,
                     "with_findings": 1, "sites": 3}


def test_seed_cameras_runs_once_on_an_older_install(session_factory):
    with session_factory() as db:
        demo.seed(db)
        again = demo.seed(db)
        assert again["skipped"] == "demo data already present" and "cameras" not in again
        assert demo.seed_cameras(db) == {"skipped": "demo cameras already present"}
        # clear-demo takes the cameras (and any VLAN change) away too
        cam = db.scalars(select(Asset).where(Asset.hostname == "cam-001-stockroom")).one()
        vlan.request_change(db, cam, 50, "move it", "secops")
        db.commit()
        demo.clear(db)
        assert cameras.camera_rows(db) == []
        assert db.scalars(select(VlanChange)).first() is None


def test_camera_items_rank_in_overwatch(session_factory):
    with session_factory() as db:
        demo.seed(db)
        items = [i for i in ranked(db) if i["source"] == "cameras"]
    assert {i["rule"] for i in items} == {"camera_offline", "camera_wrong_vlan"}
    wrong = next(i for i in items if i["device"]["hostname"] == "cam-001-stockroom")
    assert wrong["severity"] == "HIGH" and "VLAN 50" in wrong["next_step"]


def test_agent_camera_long_gone_stops_nagging(session_factory):
    with session_factory() as db:
        db.add(Asset(site_id="S1", mac_address="0C:75:D2:00:00:09", ip_address="10.0.50.9", vlan_id=50,
                     role=AssetRole.CAMERA, status=ApprovalStatus.APPROVED,
                     last_seen=datetime.now(timezone.utc) - timedelta(days=45)))
        db.commit()
        assert cameras.camera_rows(db)[0]["health"] == "offline"
        assert cameras.camera_gaps(db) == []


def test_camera_pci_status():
    a = Asset(site_id="S", mac_address="x", ip_address="1", role=AssetRole.CAMERA, status=ApprovalStatus.APPROVED)
    assert pci_status(a)[0] == PCI_CANNOT_ACCEPT


def test_cameras_api(admin):
    with admin.session_factory() as db:
        demo.seed(db)
    r = admin.get("/api/v1/cameras")
    assert r.status_code == 200 and r.json()["summary"]["total"] == 10
    assert len(admin.get("/api/v1/cameras?site_id=DEMO-STORE-001").json()["cameras"]) == 3


# --- VLAN changes ---------------------------------------------------------------------

class FakeSwitch:
    """A Meraki network with one switch. The device sits on port 7, alone, VLAN 20."""
    def __init__(self, connection="Wired", port_type="access", neighbours=(), port_vlan=20):
        self.connection, self.port_type, self.neighbours = connection, port_type, list(neighbours)
        self.vlan = port_vlan
        self.puts = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.startswith("/api/v1/networks/N_1/clients/"):
            return httpx.Response(200, json={"mac": "0c:75:d2:00:00:01", "recentDeviceConnection": self.connection,
                                             "recentDeviceSerial": "Q2SW-0001", "recentDeviceName": "ms-042",
                                             "switchport": "7"})
        if path == "/api/v1/devices/Q2SW-0001/clients":
            clients = [{"mac": "0c:75:d2:00:00:01", "switchport": "7"}, {"mac": "aa:aa:aa:00:00:01", "switchport": "3"}]
            return httpx.Response(200, json=clients + [{"mac": m, "switchport": "7"} for m in self.neighbours])
        if path == "/api/v1/devices/Q2SW-0001/switch/ports/7":
            if request.method == "PUT":
                import json
                self.vlan = json.loads(request.content)["vlan"]
                self.puts.append(self.vlan)
            return httpx.Response(200, json={"portId": "7", "type": self.port_type, "vlan": self.vlan})
        return httpx.Response(404)

    def client(self):
        return MerakiClient("k", http=httpx.Client(transport=httpx.MockTransport(self.handler)))


@pytest.fixture()
def store(session_factory, monkeypatch):
    monkeypatch.setattr(settings, "vlan_profiles", {"POS": 20, "Cameras": 50, "Guest": 99})
    db = session_factory()
    db.add(MerakiNetwork(network_id="N_1", org_id="O", name="STORE-042", site_id="STORE-042"))
    cam = Asset(site_id="STORE-042", mac_address="0C:75:D2:00:00:01", ip_address="10.42.20.40", vlan_id=20,
                role=AssetRole.CAMERA, status=ApprovalStatus.APPROVED, hostname="cam-042")
    db.add(cam)
    db.flush()
    yield db, cam
    db.close()


def test_vlan_change_waits_then_moves_the_port_and_reverts(store):
    db, cam = store
    sw = FakeSwitch()
    ch = vlan.request_change(db, cam, 50, "camera on till VLAN", "analyst1")
    assert ch.status == "PENDING" and ch.to_label == "Cameras" and sw.puts == []
    # Asking twice for the same thing returns the same request
    assert vlan.request_change(db, cam, 50, "again", "analyst1").id == ch.id
    vlan.approve(db, ch, "secops", client=sw.client())
    assert ch.status == "APPLIED", ch.result
    assert sw.puts == [50] and ch.from_vlan == 20 and ch.port_id == "7" and ch.switch_serial == "Q2SW-0001"
    assert cam.vlan_id == 50 and "VLAN 20 to VLAN 50" in ch.result
    vlan.revert(db, ch, "secops", client=sw.client())
    assert ch.status == "REVERTED" and sw.puts == [50, 20] and cam.vlan_id == 20
    actions = [e.action for e in db.scalars(select(AuditEvent).order_by(AuditEvent.id))]
    assert actions == ["vlan_change_requested", "vlan_change_approved", "vlan_change_reverted"]


@pytest.mark.parametrize("sw,why", [
    (FakeSwitch(connection="Wireless"), "Wi-Fi"),
    (FakeSwitch(port_type="trunk"), "trunk port"),
    (FakeSwitch(neighbours=["bb:bb:bb:00:00:01"]), "other device"),
])
def test_vlan_change_refuses_unsafe_ports(store, sw, why):
    db, cam = store
    ch = vlan.request_change(db, cam, 50, "move", "analyst1")
    vlan.approve(db, ch, "secops", client=sw.client())
    assert ch.status == "FAILED" and why in ch.result
    assert sw.puts == [] and cam.vlan_id == 20


def test_vlan_change_request_rules(store):
    db, cam = store
    with pytest.raises(vlan.VlanRefused, match="isn't a named VLAN"):
        vlan.request_change(db, cam, 77, "typo", "a")
    with pytest.raises(vlan.VlanRefused, match="already on VLAN 20"):
        vlan.request_change(db, cam, 20, "same", "a")
    gear = Asset(site_id="STORE-042", mac_address="9C:E3:30:00:00:01", ip_address="10.42.1.2",
                 os_family="Cisco Meraki MS120-8LP", status=ApprovalStatus.APPROVED)
    db.add(gear)
    db.flush()
    with pytest.raises(vlan.VlanRefused, match="Meraki network gear"):
        vlan.request_change(db, gear, 50, "no", "a")
    vlan.request_change(db, cam, 50, "first", "a")
    with pytest.raises(vlan.VlanRefused, match="still pending"):
        vlan.request_change(db, cam, 99, "second", "a")


def test_revert_leaves_a_port_someone_else_changed(store):
    db, cam = store
    sw = FakeSwitch()
    ch = vlan.request_change(db, cam, 50, "move", "a")
    vlan.approve(db, ch, "secops", client=sw.client())
    sw.vlan = 99                      # a network engineer moved it again in the Meraki dashboard
    with pytest.raises(ValueError, match="someone changed it"):
        vlan.revert(db, ch, "secops", client=sw.client())
    assert ch.status == "APPLIED" and sw.puts == [50]


def test_demo_site_vlan_change_needs_no_meraki(session_factory):
    with session_factory() as db:
        demo.seed(db)
        cam = db.scalars(select(Asset).where(Asset.hostname == "cam-001-stockroom")).one()
        ch = vlan.request_change(db, cam, 50, "camera on till VLAN", "secops")
        vlan.approve(db, ch, "secops")
        assert ch.status == "APPLIED" and "no Meraki call" in ch.result and cam.vlan_id == 50
        row = next(r for r in cameras.camera_rows(db) if r["hostname"] == "cam-001-stockroom")
        assert not row["wrong_vlan"]
        vlan.revert(db, ch, "secops")
        assert cam.vlan_id == 20


def test_vlan_api_roles_and_flow(client, admin):
    with admin.session_factory() as db:
        demo.seed(db)
        cam_id = db.scalars(select(Asset.id).where(Asset.hostname == "cam-001-stockroom")).one()
    prof = admin.get("/api/v1/vlan-profiles?site_id=DEMO-STORE-001").json()
    assert {"name": "Cameras", "vlan": 50} in prof["profiles"] and prof["camera_vlans"] == [50]
    assert admin.get("/api/v1/vlan-profiles?site_id=STORE-REAL").json()["profiles"] == []
    bad = admin.post("/api/v1/vlan-changes", json={"asset_id": cam_id, "to_vlan": 77, "reason": "typo"})
    assert bad.status_code == 400 and "named VLAN" in bad.json()["detail"]
    r = admin.post("/api/v1/vlan-changes", json={"asset_id": cam_id, "to_vlan": 50, "reason": "till VLAN"})
    assert r.status_code == 200 and r.json()["status"] == "PENDING"
    cid = r.json()["id"]
    assert admin.get("/api/v1/vlan-changes?status=pending").json()[0]["id"] == cid
    ok = admin.post(f"/api/v1/vlan-changes/{cid}/approve")
    assert ok.status_code == 200 and ok.json()["status"] == "APPLIED"
    assert admin.post(f"/api/v1/vlan-changes/{cid}/approve").status_code == 409
    assert admin.post(f"/api/v1/vlan-changes/{cid}/revert").json()["status"] == "REVERTED"
    assert admin.post("/api/v1/vlan-changes/9999/approve").status_code == 404


def test_analyst_can_ask_but_not_approve(client):
    from tests.test_sessions_mfa import login
    from app.auth import hash_password
    from app.database import AdminUser
    with client.session_factory() as db:
        demo.seed(db)
        db.add(AdminUser(username="u-analyst", password_hash=hash_password("a-long-enough-passphrase"), role="analyst"))
        db.commit()
        cam_id = db.scalars(select(Asset.id).where(Asset.hostname == "cam-001-stockroom")).one()
    assert login(client, username="u-analyst", password="a-long-enough-passphrase").status_code == 200
    r = client.post("/api/v1/vlan-changes", json={"asset_id": cam_id, "to_vlan": 50, "reason": "till VLAN"})
    assert r.status_code == 200
    for action in ("approve", "reject", "revert"):
        assert client.post(f"/api/v1/vlan-changes/{r.json()['id']}/{action}").status_code == 403
