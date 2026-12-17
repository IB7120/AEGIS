"""Attack watch endpoints: the list for the dashboard, dismiss/unblock, and the tripwire."""
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import attackwatch
from app.auth import require_admin, require_analyst
from app.config import settings
from app.database import AdminUser, SecurityEvent, audit, get_db

router = APIRouter(prefix="/api/v1")


@router.get("/attackwatch")
def list_events(days: int = 30, _admin: AdminUser = Depends(require_admin), db: Session = Depends(get_db)):
    since = datetime.now(timezone.utc) - timedelta(days=min(max(days, 1), 90))
    rows = db.scalars(select(SecurityEvent).where(SecurityEvent.alerted_at.is_not(None),
                                                  SecurityEvent.last_seen >= since)
                      .order_by(SecurityEvent.last_seen.desc()).limit(500)).all()
    return [attackwatch.event_out(r) for r in rows]


@router.post("/attackwatch/{event_id}/dismiss")
def dismiss(event_id: int, request: Request, admin: AdminUser = Depends(require_analyst),
            db: Session = Depends(get_db)):
    """Closes the event and lifts any block on its IP. Audited: an attacker with a stolen
    analyst login can unblock themselves, but not without leaving their name in the chain."""
    row = db.get(SecurityEvent, event_id)
    if row is None:
        raise HTTPException(404, "No such event")
    was_blocked = row.blocked_until is not None
    row.status, row.dismissed_by, row.blocked_until = "dismissed", admin.username, None
    if row.source_ip and row.site_id == attackwatch.HUB:
        attackwatch.forget_block(row.source_ip)
    audit(db, admin.username, "attack_event_dismissed", f"security_event:{row.id}",
          client_ip=request.headers.get("x-real-ip"), kind=row.kind, source=row.source_key, unblocked=was_blocked)
    return attackwatch.event_out(row)


@router.api_route(attackwatch.TRIPWIRE_PATH[len("/api/v1"):],
                  methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                  include_in_schema=False)
def tripwire(request: Request):
    """nginx sends every path the dashboard never uses here. The middleware has already
    scored it; this only answers like a plain web server would."""
    original = (request.headers.get("x-original-uri") or "").split("?", 1)[0]
    if settings.attack_honeytokens and original == "/.env" and request.method in ("GET", "HEAD"):
        return PlainTextResponse(attackwatch.bait_env())
    return PlainTextResponse("Not Found", status_code=404)
