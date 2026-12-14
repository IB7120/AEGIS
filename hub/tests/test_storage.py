"""Fix 2: assets persist in the database and agent reports upsert instead of duplicating."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import ApprovalStatus, Asset, AssetRole, Base, get_db
from app.main import app


@pytest.fixture()
def client():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    TestingSession = sessionmaker(bind=engine, expire_on_commit=False)

    def override_db():
        db = TestingSession()
        try:
            yield db
            db.commit()
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    with TestClient(app) as c:
        c.session_factory = TestingSession
        yield c
    app.dependency_overrides.clear()


def _report(client, **overrides):
    payload = {"site_id": "STORE-001", "ip_address": "10.10.1.50", "mac_address": "00:1a:2b:3c:4d:5e"}
    payload.update(overrides)
    resp = client.post("/api/v1/ingest/passive", json=payload)
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_repeat_reports_upsert_one_asset(client):
    first = _report(client)
    second = _report(client, ip_address="10.10.1.51", hostname="till-01")
    assert first["asset_id"] == second["asset_id"]

    with client.session_factory() as db:
        assets = db.scalars(select(Asset)).all()
    assert len(assets) == 1
    assert assets[0].ip_address == "10.10.1.51"
    assert assets[0].hostname == "till-01"
    assert assets[0].mac_address == "00:1A:2B:3C:4D:5E"


def test_same_mac_at_two_sites_is_two_assets(client):
    a = _report(client, site_id="STORE-001")
    b = _report(client, site_id="STORE-042")
    assert a["asset_id"] != b["asset_id"]


def test_dhcp_report_from_0000_keeps_known_ip(client):
    _report(client, ip_address="10.10.1.50")
    _report(client, ip_address="0.0.0.0", dhcp_fingerprint="1,3,6,15")
    with client.session_factory() as db:
        asset = db.scalars(select(Asset)).one()
    assert asset.ip_address == "10.10.1.50"
    assert asset.dhcp_fingerprint == "1,3,6,15"


def test_admin_approval_survives_later_reports(client):
    asset_id = _report(client)["asset_id"]
    resp = client.post(
        "/api/v1/gatekeeper/bulk-approve",
        json={"asset_ids": [asset_id], "assigned_role": AssetRole.STORE_ROUTER.value},
    )
    assert resp.json()["approved_ids"] == [asset_id]

    status = _report(client, hostname="rtr-store001")["status"]
    assert status == ApprovalStatus.APPROVED


def test_late_printer_detection_downgrades_approved_asset(client):
    asset_id = _report(client, mac_address="00:11:22:33:44:55")["asset_id"]
    client.post(
        "/api/v1/gatekeeper/bulk-approve",
        json={"asset_ids": [asset_id], "assigned_role": AssetRole.WORKSTATION.value},
    )
    result = _report(client, mac_address="00:11:22:33:44:55", mdns_services=["_ipp._tcp.local"])
    assert result["status"] == ApprovalStatus.PASSIVE_ONLY
    assert result["role"] == AssetRole.PRINTER


def test_pending_list_and_pci_export_read_from_db(client):
    _report(client)
    pending = client.get("/api/v1/assets", params={"status": "PENDING_APPROVAL"}).json()
    assert len(pending) == 1
    csv_text = client.get("/api/v1/compliance/pci-exception-log").text
    assert "00:1A:2B:3C:4D:5E" in csv_text
