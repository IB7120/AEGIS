import logging
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import Depends, FastAPI, HTTPException, Response, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.auth import (
    SESSION_COOKIE, issue_session, require_admin, require_agent, verify_password,
)
from app.database import (
    AdminUser, AgentToken, AlertStatus, ApprovalStatus, Asset, AssetRole, CveIntel, Finding, FindingStatus,
    FleetAlert, get_db,
)
from app.gatekeeper.classifier import (
    AUTH_ELIGIBLE_ROLES, ClassificationResult, classify_discovered_asset, is_laa_randomized_mac,
)
from app.scanner.auth_readonly import generate_pci_exception_log_csv

app = FastAPI(title="Digital Cybersecurity Consultant — Retail Hub API", version="1.1.0")

UNKNOWN_IP = "0.0.0.0"
log = logging.getLogger("dcc.api")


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


class LoginRequest(BaseModel):
    username: str
    password: str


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


@app.post("/api/v1/auth/login")
def login(req: LoginRequest, response: Response, db: Session = Depends(get_db)):
    user = db.scalars(select(AdminUser).where(AdminUser.username == req.username)).one_or_none()
    if user is None or not user.is_active or not verify_password(req.password, user.password_hash):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid username or password")
    response.set_cookie(
        SESSION_COOKIE,
        issue_session(user.username),
        max_age=settings.session_ttl_minutes * 60,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
    )
    return {"username": user.username}


@app.post("/api/v1/auth/logout")
def logout(response: Response):
    response.delete_cookie(SESSION_COOKIE)
    return {"ok": True}


@app.get("/api/v1/auth/me")
def me(admin: AdminUser = Depends(require_admin)):
    return {"username": admin.username}


@app.post("/api/v1/ingest/passive")
def ingest_passive(
    obs: PassiveObservationIn,
    agent: AgentToken = Depends(require_agent),
    db: Session = Depends(get_db),
):
    # A store's token only vouches for that store's observations
    if obs.site_id != agent.site_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Token is not valid for this site_id")
    mac = obs.mac_address.strip().upper().replace("-", ":")
    asset = db.scalars(
        select(Asset).where(Asset.site_id == obs.site_id, Asset.mac_address == mac)
    ).one_or_none()

    is_new = asset is None
    if is_new:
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
    if is_new and _is_rogue_candidate(db, asset):
        _queue_rogue_alert(asset)
    return {"asset_id": asset.id, "status": asset.status, "role": asset.role}


def _is_rogue_candidate(db: Session, asset: Asset) -> bool:
    """New, non-randomized MAC, awaiting approval, at a site that finished onboarding."""
    if asset.status != ApprovalStatus.PENDING_APPROVAL or is_laa_randomized_mac(asset.mac_address):
        return False
    first = db.scalar(select(func.min(Asset.first_seen)).where(Asset.site_id == asset.site_id, Asset.id != asset.id))
    if first is None:
        return False
    if first.tzinfo is None:
        first = first.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - first > timedelta(days=settings.rogue_device_after_days)


def _queue_rogue_alert(asset: Asset) -> None:
    try:
        from app.celery_app import notify_rogue

        notify_rogue.delay(asset.site_id, asset.ip_address, asset.mac_address)
    except Exception as exc:  # noqa: BLE001 - alerting trouble must never block ingest
        log.warning("Could not queue rogue-device alert for %s: %s", asset.mac_address, exc)


@app.get("/api/v1/assets", response_model=List[AssetOut])
def list_assets(
    status: Optional[ApprovalStatus] = None,
    _admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    query = select(Asset).order_by(Asset.site_id, Asset.ip_address)
    if status is not None:
        query = query.where(Asset.status == status)
    return db.scalars(query).all()


@app.post("/api/v1/gatekeeper/bulk-approve")
def day1_bulk_approve(
    req: BulkApproveRequest,
    _admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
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


class AlertOut(BaseModel):
    id: int
    cve_id: Optional[str]
    title: str
    severity: str
    composite_risk_score: float
    in_cisa_kev: bool
    epss_score: float
    patch_available: Optional[bool]
    affected_site_ids: List[str]
    affected_asset_ids: List[int]
    status: AlertStatus
    requires_unverified_warning: bool = False
    ui_warning_banner: Optional[str] = None
    remediation: Optional[dict] = None

    model_config = {"from_attributes": True}


class AlertStatusIn(BaseModel):
    status: AlertStatus


@app.get("/api/v1/alerts", response_model=List[AlertOut])
def list_alerts(
    include_resolved: bool = False,
    _admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    query = select(FleetAlert).order_by(FleetAlert.composite_risk_score.desc(), FleetAlert.id)
    if not include_resolved:
        query = query.where(FleetAlert.status != AlertStatus.RESOLVED)
    out = []
    for a in db.scalars(query).all():
        item = AlertOut.model_validate(a)
        payload = a.remediation_payload or {}
        if payload:
            # local_context holds internal identifiers for the hub's own use; keep it off the wire
            item.remediation = {k: v for k, v in payload.items() if k != "local_context"}
        item.requires_unverified_warning = bool(payload.get("requires_unverified_warning")) or a.patch_available is False
        item.ui_warning_banner = payload.get("ui_warning_banner") or (
            "No vendor patch yet: containment only, admin review required" if a.patch_available is False else None)
        out.append(item)
    return out


@app.post("/api/v1/alerts/{alert_id}/status")
def set_alert_status(
    alert_id: int,
    body: AlertStatusIn,
    _admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    alert = db.get(FleetAlert, alert_id)
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    alert.status = body.status
    return {"id": alert.id, "status": alert.status}


@app.get("/api/v1/alerts/{alert_id}/findings")
def alert_findings(alert_id: int, _admin: AdminUser = Depends(require_admin), db: Session = Depends(get_db)):
    alert = db.get(FleetAlert, alert_id)
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    rows = db.execute(
        select(Finding, Asset).join(Asset, Asset.id == Finding.asset_id)
        .where(Finding.cve_id == alert.cve_id, Finding.status == FindingStatus.OPEN,
               Asset.id.in_(alert.affected_asset_ids or [-1]))
    ).all()
    return [{
        "asset_id": a.id, "site_id": a.site_id, "ip_address": a.ip_address, "hostname": a.hostname,
        "package": f.package_or_cpe, "installed_version": f.installed_version, "fixed_version": f.fixed_version,
        "advisory_id": f.advisory_id,
    } for f, a in rows]


@app.get("/api/v1/sites")
def list_sites(_admin: AdminUser = Depends(require_admin), db: Session = Depends(get_db)):
    """Per-site counts for the topology map."""
    assets = db.execute(select(Asset.site_id, Asset.status, func.count()).group_by(Asset.site_id, Asset.status)).all()
    findings = dict(db.execute(
        select(Asset.site_id, func.count(Finding.id)).join(Finding, Finding.asset_id == Asset.id)
        .where(Finding.status == FindingStatus.OPEN).group_by(Asset.site_id)
    ).all())
    sites: dict[str, dict] = {}
    for site_id, st, n in assets:
        s = sites.setdefault(site_id, {"site_id": site_id, "assets": 0, "pending": 0, "open_findings": 0})
        s["assets"] += n
        if st == ApprovalStatus.PENDING_APPROVAL:
            s["pending"] += n
    for site_id, n in findings.items():
        sites.setdefault(site_id, {"site_id": site_id, "assets": 0, "pending": 0, "open_findings": 0})["open_findings"] = n
    return sorted(sites.values(), key=lambda s: s["site_id"])


@app.get("/api/v1/health")
def health():
    return {"ok": True}


@app.get("/api/v1/compliance/pci-exception-log")
def export_pci_exception_log(
    _admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    csv_data = generate_pci_exception_log_csv(list(db.scalars(select(Asset)).all()))
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=pci_dss_11_3_1_2_exceptions.csv"},
    )
