from fastapi import FastAPI, HTTPException, Response
from pydantic import BaseModel
from typing import List, Optional
from app.config import settings
from app.database import ApprovalStatus, Asset, AssetRole
from app.gatekeeper.classifier import classify_discovered_asset, AUTH_ELIGIBLE_ROLES
from app.scanner.auth_readonly import generate_pci_exception_log_csv

app = FastAPI(title="Digital Cybersecurity Consultant — Retail Hub API", version="1.0.0")

# In-memory store placeholder (replace with SQLAlchemy session dependency in deployment)
ASSETS_DB: dict[int, Asset] = {}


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


@app.post("/api/v1/ingest/passive")
def ingest_passive(obs: PassiveObservationIn):
    result = classify_discovered_asset(
        ip_address=obs.ip_address,
        mac_address=obs.mac_address,
        vlan_id=obs.vlan_id,
        dhcp_fingerprint=obs.dhcp_fingerprint,
        mdns_services=obs.mdns_services,
        excluded_ips=settings.excluded_ips,
        sensitive_vlans=settings.sensitive_vlans,
    )
    new_id = len(ASSETS_DB) + 1
    asset = Asset(
        id=new_id,
        site_id=obs.site_id,
        ip_address=obs.ip_address,
        mac_address=obs.mac_address.upper(),
        hostname=obs.hostname,
        vlan_id=obs.vlan_id,
        dhcp_fingerprint=obs.dhcp_fingerprint,
        role=result.role,
        status=result.status,
        auth_scan_eligible=result.auth_scan_eligible,
        auth_exception_reason=result.auth_exception_reason,
    )
    ASSETS_DB[new_id] = asset
    return {"asset_id": new_id, "status": asset.status, "role": asset.role}


@app.post("/api/v1/gatekeeper/bulk-approve")
def day1_bulk_approve(req: BulkApproveRequest):
    """Day-1 Bulk-Approve workflow for initial multi-site onboarding."""
    approved = []
    for aid in req.asset_ids:
        asset = ASSETS_DB.get(aid)
        if not asset or asset.status != ApprovalStatus.PENDING_APPROVAL:
            continue
        asset.role = req.assigned_role
        asset.status = ApprovalStatus.APPROVED
        asset.auth_scan_eligible = req.assigned_role in AUTH_ELIGIBLE_ROLES
        asset.auth_exception_reason = (
            None if asset.auth_scan_eligible
            else f"PCI DSS 11.3.1.2 Exception: {req.assigned_role.value} excluded from credentialed scanning."
        )
        approved.append(aid)
    return {"approved_count": len(approved), "approved_ids": approved}


@app.get("/api/v1/compliance/pci-exception-log")
def export_pci_exception_log():
    csv_data = generate_pci_exception_log_csv(list(ASSETS_DB.values()))
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=pci_dss_11_3_1_2_exceptions.csv"},
    )
