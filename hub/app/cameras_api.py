"""Dashboard endpoints for cameras and VLAN changes."""
from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import cameras
from app.auth import require_admin, require_analyst, require_full_admin
from app.config import settings
from app.database import AdminUser, Asset, VlanChange, get_db
from app.meraki import vlan
from app.meraki.client import MerakiError

router = APIRouter(prefix="/api/v1")


def _ip(request: Request) -> Optional[str]:
    return request.headers.get("x-real-ip") or (request.client.host if request.client else None)


@router.get("/cameras")
def list_cameras(site_id: Optional[str] = None, _admin: AdminUser = Depends(require_admin),
                 db: Session = Depends(get_db)):
    rows = cameras.camera_rows(db, site_id)
    return {"summary": cameras.summary(rows), "cameras": rows,
            "offline_minutes": settings.camera_offline_minutes}


class VlanChangeIn(BaseModel):
    asset_id: int
    to_vlan: int = Field(ge=1, le=4094)
    reason: str = Field(min_length=3, max_length=500)


class VlanChangeOut(BaseModel):
    id: int
    asset_id: int
    site_id: str
    mac_address: str
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    to_vlan: int
    to_label: Optional[str] = None
    from_vlan: Optional[int] = None
    reason: str
    status: str
    requested_by: str
    requested_at: datetime
    decided_by: Optional[str] = None
    decided_at: Optional[datetime] = None
    switch_name: Optional[str] = None
    switch_serial: Optional[str] = None
    port_id: Optional[str] = None
    result: Optional[str] = None


def _out(db: Session, c: VlanChange) -> VlanChangeOut:
    a = db.get(Asset, c.asset_id)
    return VlanChangeOut(id=c.id, asset_id=c.asset_id, site_id=c.site_id, mac_address=c.mac_address,
                         hostname=a.hostname if a else None, ip_address=a.ip_address if a else None,
                         to_vlan=c.to_vlan, to_label=c.to_label, from_vlan=c.from_vlan, reason=c.reason,
                         status=c.status, requested_by=c.requested_by, requested_at=c.requested_at,
                         decided_by=c.decided_by, decided_at=c.decided_at, switch_name=c.switch_name,
                         switch_serial=c.switch_serial, port_id=c.port_id, result=c.result)


@router.get("/vlan-profiles")
def get_vlan_profiles(site_id: str = "", _admin: AdminUser = Depends(require_admin)):
    """Named VLANs for one store (the demo set for DEMO- stores when VLAN_PROFILES is empty)."""
    return {"profiles": [{"name": k, "vlan": v} for k, v in cameras.vlan_profiles(site_id).items()],
            "camera_vlans": cameras.camera_vlans(site_id),
            "configured": bool(settings.vlan_profiles),
            "meraki_configured": bool(settings.meraki_write_key and settings.meraki_org_id)}


@router.get("/vlan-changes", response_model=List[VlanChangeOut])
def list_vlan_changes(status: Optional[str] = None, asset_id: Optional[int] = None,
                      _admin: AdminUser = Depends(require_admin), db: Session = Depends(get_db)):
    q = select(VlanChange).order_by(VlanChange.requested_at.desc(), VlanChange.id.desc())
    if status:
        q = q.where(VlanChange.status == status.upper())
    if asset_id is not None:
        q = q.where(VlanChange.asset_id == asset_id)
    return [_out(db, c) for c in db.scalars(q.limit(500)).all()]


@router.post("/vlan-changes", response_model=VlanChangeOut)
def create_vlan_change(body: VlanChangeIn, admin: AdminUser = Depends(require_analyst),
                       db: Session = Depends(get_db)):
    asset = db.get(Asset, body.asset_id)
    if asset is None:
        raise HTTPException(404, "No such asset")
    try:
        c = vlan.request_change(db, asset, body.to_vlan, body.reason.strip(), admin.username)
    except vlan.VlanRefused as e:
        raise HTTPException(400, str(e))
    return _out(db, c)


def _decide(action, change_id: int, request: Request, admin: AdminUser, db: Session):
    c = db.get(VlanChange, change_id)
    if c is None:
        raise HTTPException(404, "No such VLAN change")
    try:
        action(db, c, admin.username, client_ip=_ip(request))
    except ValueError as e:
        raise HTTPException(409, str(e))
    except MerakiError as e:
        raise HTTPException(502, str(e))
    return _out(db, c)


@router.post("/vlan-changes/{change_id}/approve", response_model=VlanChangeOut)
def approve_vlan_change(change_id: int, request: Request, admin: AdminUser = Depends(require_full_admin),
                        db: Session = Depends(get_db)):
    return _decide(vlan.approve, change_id, request, admin, db)


@router.post("/vlan-changes/{change_id}/reject", response_model=VlanChangeOut)
def reject_vlan_change(change_id: int, request: Request, admin: AdminUser = Depends(require_full_admin),
                       db: Session = Depends(get_db)):
    return _decide(vlan.reject, change_id, request, admin, db)


@router.post("/vlan-changes/{change_id}/revert", response_model=VlanChangeOut)
def revert_vlan_change(change_id: int, request: Request, admin: AdminUser = Depends(require_full_admin),
                       db: Session = Depends(get_db)):
    return _decide(vlan.revert, change_id, request, admin, db)
