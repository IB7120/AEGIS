"""Dashboard endpoints for quarantine requests and the Meraki sync."""
from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import require_admin, require_analyst, require_full_admin
from app.config import settings
from app.database import AdminUser, Asset, QuarantineRequest, QuarantineStatus, get_db
from app.meraki import service
from app.meraki.client import MerakiError

router = APIRouter(prefix="/api/v1")


class QuarantineIn(BaseModel):
    asset_id: int
    reason: str = Field(min_length=3, max_length=500)


class QuarantineOut(BaseModel):
    id: int
    asset_id: int
    site_id: str
    mac_address: str
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    reason: str
    cve_ids: List[str] = []
    status: QuarantineStatus
    trigger: Optional[str] = None
    requested_by: str
    requested_at: datetime
    decided_by: Optional[str] = None
    decided_at: Optional[datetime] = None
    policy: Optional[str] = None
    result: Optional[str] = None


def _ip(request: Request) -> Optional[str]:
    return request.headers.get("x-real-ip") or (request.client.host if request.client else None)


def _out(db: Session, r: QuarantineRequest) -> QuarantineOut:
    a = db.get(Asset, r.asset_id)
    return QuarantineOut(id=r.id, asset_id=r.asset_id, site_id=r.site_id, mac_address=r.mac_address,
                         hostname=a.hostname if a else None, ip_address=a.ip_address if a else None,
                         reason=r.reason, cve_ids=r.cve_ids or [], status=r.status, trigger=r.trigger,
                         requested_by=r.requested_by, requested_at=r.requested_at,
                         decided_by=r.decided_by, decided_at=r.decided_at, policy=r.policy, result=r.result)


def _get(db: Session, request_id: int) -> QuarantineRequest:
    r = db.get(QuarantineRequest, request_id)
    if r is None:
        raise HTTPException(404, "No such quarantine request")
    return r


@router.get("/quarantine", response_model=List[QuarantineOut])
def list_quarantine(status: Optional[QuarantineStatus] = None, asset_id: Optional[int] = None,
                    _admin: AdminUser = Depends(require_admin), db: Session = Depends(get_db)):
    q = select(QuarantineRequest).order_by(QuarantineRequest.requested_at.desc(), QuarantineRequest.id.desc())
    if status is not None:
        q = q.where(QuarantineRequest.status == status)
    if asset_id is not None:
        q = q.where(QuarantineRequest.asset_id == asset_id)
    return [_out(db, r) for r in db.scalars(q.limit(500)).all()]


@router.post("/quarantine", response_model=QuarantineOut)
def create_quarantine(body: QuarantineIn, request: Request,
                      admin: AdminUser = Depends(require_analyst), db: Session = Depends(get_db)):
    asset = db.get(Asset, body.asset_id)
    if asset is None:
        raise HTTPException(404, "No such asset")
    if service.is_meraki_asset(asset):
        raise HTTPException(400, "This is Meraki network gear; quarantine works on client devices")
    r = service.request_quarantine(db, asset, body.reason.strip(), admin.username)
    r.trigger = r.trigger or "manual"
    return _out(db, r)


def _decide(action, request_id: int, request: Request, admin: AdminUser, db: Session):
    r = _get(db, request_id)
    try:
        action(db, r, admin.username, client_ip=_ip(request))
    except ValueError as e:
        raise HTTPException(409, str(e))
    except MerakiError as e:
        raise HTTPException(502, str(e))
    return _out(db, r)


@router.post("/quarantine/{request_id}/approve", response_model=QuarantineOut)
def approve_quarantine(request_id: int, request: Request,
                       admin: AdminUser = Depends(require_full_admin), db: Session = Depends(get_db)):
    return _decide(service.approve, request_id, request, admin, db)


@router.post("/quarantine/{request_id}/reject", response_model=QuarantineOut)
def reject_quarantine(request_id: int, request: Request,
                      admin: AdminUser = Depends(require_full_admin), db: Session = Depends(get_db)):
    return _decide(service.reject, request_id, request, admin, db)


@router.post("/quarantine/{request_id}/release", response_model=QuarantineOut)
def release_quarantine(request_id: int, request: Request,
                       admin: AdminUser = Depends(require_full_admin), db: Session = Depends(get_db)):
    return _decide(service.release, request_id, request, admin, db)


@router.get("/meraki/status")
def meraki_status(_admin: AdminUser = Depends(require_admin)):
    return {"configured": bool(settings.meraki_read_key and settings.meraki_org_id),
            "quarantine_policy": service._policy()[2],
            "auto_mode": settings.quarantine_auto_mode,
            "rogue_vlans": settings.quarantine_rogue_vlans,
            "store_daily_max": settings.quarantine_auto_store_daily_max,
            "fleet_daily_max": settings.quarantine_auto_fleet_daily_max,
            "guest_policy": settings.meraki_guest_group_policy_id or None}
