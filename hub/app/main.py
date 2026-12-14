from datetime import datetime, timezone
from typing import List, Optional

from fastapi import Depends, FastAPI, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import ApprovalStatus, Asset, AssetRole, get_db
from app.gatekeeper.classifier import AUTH_ELIGIBLE_ROLES, ClassificationResult, classify_discovered_asset
from app.scanner.auth_readonly import generate_pci_exception_log_csv

app = FastAPI(title="Digital Cybersecurity Consultant — Retail Hub API", version="1.1.0")

UNKNOWN_IP = "0.0.0.0"


class PassiveObservationIn(BaseModel):
    site_id: str
    ip_address: str
    mac_address: str
    hostname: Optional[str] = None
    vlan_id: Optional[int] = None
    dhcp_fingerprint: Optional[str] = None
    mdns_services: Optional[List[str]] = None


class BulkApproveRequest(BaseModel):
    asset_ids: List[int]
    assigned_role: AssetRole


class AssetOut(BaseModel):
    id: int
    site_id: str
    ip_address: str
    mac_address: str
    hostname: Optional[str]
    vlan_id: Optional[int]
    role: AssetRole
    status: ApprovalStatus

    model_config = {"from_attributes": True}


def _apply_classification(asset: Asset, result: ClassificationResult) -> None:
    asset.role = result.role
    asset.status = result.status
    asset.auth_scan_eligible = result.auth_scan_eligible
    asset.auth_exception_reason = result.auth_exception_reason


def _merge_classification(asset: Asset, result: ClassificationResult) -> None:
    """Decide whether a fresh passive classification may override the stored one.

    Safety outcomes always win: a device that moves into an excluded range or
    turns out to be a printer gets locked down even if an admin approved it.
    Otherwise an admin's decision stands and only PENDING assets are reclassified.
    """
    if result.status == ApprovalStatus.BLOCKED_EXCLUDED:
        _apply_classification(asset, result)
    elif result.role == AssetRole.PRINTER:
        _apply_classification(asset, result)
    elif asset.status in (None, ApprovalStatus.PENDING_APPROVAL):
        _apply_classification(asset, result)


@app.post("/api/v1/ingest/passive")
def ingest_passive(obs: PassiveObservationIn, db: Session = Depends(get_db)):
    mac = obs.mac_address.strip().upper().replace("-", ":")
    asset = db.scalars(
        select(Asset).where(Asset.site_id == obs.site_id, Asset.mac_address == mac)
    ).one_or_none()

    if asset is None:
        asset = Asset(site_id=obs.site_id, mac_address=mac, ip_address=obs.ip_address, status=None)
        db.add(asset)

    # Merge what this observation adds; never overwrite known facts with blanks
    if obs.ip_address and obs.ip_address != UNKNOWN_IP:
        asset.ip_address = obs.ip_address
    if obs.hostname:
        asset.hostname = obs.hostname
    if obs.vlan_id is not None:
        asset.vlan_id = obs.vlan_id
    if obs.dhcp_fingerprint:
        asset.dhcp_fingerprint = obs.dhcp_fingerprint
    if obs.mdns_services:
        asset.mdns_services = sorted(set(asset.mdns_services or []) | set(obs.mdns_services))
    asset.last_seen = datetime.now(timezone.utc)

    result = classify_discovered_asset(
        ip_address=asset.ip_address,
        mac_address=mac,
        vlan_id=asset.vlan_id,
        dhcp_fingerprint=asset.dhcp_fingerprint,
        mdns_services=asset.mdns_services,
        excluded_ips=settings.excluded_ips,
        sensitive_vlans=settings.sensitive_vlans,
    )
    _merge_classification(asset, result)
    db.flush()
    return {"asset_id": asset.id, "status": asset.status, "role": asset.role}


@app.get("/api/v1/assets", response_model=List[AssetOut])
def list_assets(status: Optional[ApprovalStatus] = None, db: Session = Depends(get_db)):
    query = select(Asset).order_by(Asset.site_id, Asset.ip_address)
    if status is not None:
        query = query.where(Asset.status == status)
    return db.scalars(query).all()


@app.post("/api/v1/gatekeeper/bulk-approve")
def day1_bulk_approve(req: BulkApproveRequest, db: Session = Depends(get_db)):
    """Day-1 Bulk-Approve workflow for initial multi-site onboarding."""
    approved = []
    assets = db.scalars(select(Asset).where(Asset.id.in_(req.asset_ids))).all()
    for asset in assets:
        if asset.status != ApprovalStatus.PENDING_APPROVAL:
            continue
        asset.role = req.assigned_role
        asset.status = ApprovalStatus.APPROVED
        asset.auth_scan_eligible = req.assigned_role in AUTH_ELIGIBLE_ROLES
        asset.auth_exception_reason = (
            None if asset.auth_scan_eligible
            else f"PCI DSS 11.3.1.2 Exception: {req.assigned_role.value} excluded from credentialed scanning."
        )
        approved.append(asset.id)
    return {"approved_count": len(approved), "approved_ids": sorted(approved)}


@app.get("/api/v1/compliance/pci-exception-log")
def export_pci_exception_log(db: Session = Depends(get_db)):
    csv_data = generate_pci_exception_log_csv(list(db.scalars(select(Asset)).all()))
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=pci_dss_11_3_1_2_exceptions.csv"},
    )
