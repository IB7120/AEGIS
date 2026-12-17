from datetime import datetime, timedelta, timezone
from typing import Literal, Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth import require_admin, require_analyst
from app.config import settings
from app.database import AdminUser, audit, get_db
from app.news import feeds
from app.news.matching import iso_utc, annotate, fleet_terms
from app.news.models import NewsItem, NewsSource

router = APIRouter(prefix="/api/v1/news")

REFRESH_COOLDOWN = timedelta(seconds=60)


@router.get("")
def list_news(
    days: int = Query(14, ge=1, le=90),
    source: Optional[str] = None,
    relevance: Literal["any", "fleet", "product"] = "any",
    q: Optional[str] = Query(None, max_length=100),
    limit: int = Query(300, ge=1, le=1000),
    _admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Newest first. relevance=fleet: only items naming a CVE open on a device;
    relevance=product: items naming a CVE in the fleet or a product the fleet runs."""
    since = datetime.now(timezone.utc) - timedelta(days=min(days, settings.news_keep_days))
    stmt = select(NewsItem).where(NewsItem.published_at >= since)
    if source:
        stmt = stmt.where(NewsItem.source == source)
    if q:
        like = f"%{q.strip()}%"
        stmt = stmt.where(NewsItem.title.ilike(like) | NewsItem.summary.ilike(like))
    rows = db.scalars(stmt.order_by(NewsItem.published_at.desc(), NewsItem.id.desc())).all()

    terms = fleet_terms(db)
    items = annotate(db, rows, terms)
    if relevance == "fleet":
        items = [i for i in items if i["relevance"] == "fleet"]
    elif relevance == "product":
        items = [i for i in items if i["relevance"] != "none"]
    return {
        "items": items[:limit],
        "total": len(items),
        "sources": _sources(db),
        "watching": sorted(({"label": t.label, "devices": len(t.devices)} for t in terms),
                           key=lambda t: (-t["devices"], t["label"])),
    }


def _sources(db: Session) -> list[dict]:
    states = {s.source: s for s in db.scalars(select(NewsSource))}
    counts = dict(db.execute(select(NewsItem.source, func.count()).group_by(NewsItem.source)).all())
    enabled = {s.id for s in feeds.enabled_sources()}
    out = []
    for s in feeds.SOURCES:
        st = states.get(s.id)
        out.append({
            "id": s.id, "name": s.name, "kind": s.kind, "home": s.home, "enabled": s.id in enabled,
            "stored": counts.get(s.id, 0),
            "last_attempt": iso_utc(st.last_attempt) if st else None,
            "last_success": iso_utc(st.last_success) if st else None,
            "last_error": st.last_error if st else None,
        })
    return out


@router.post("/refresh")
def refresh_now(request: Request, admin: AdminUser = Depends(require_analyst), db: Session = Depends(get_db)):
    """Read every source now instead of waiting for the 30-minute schedule."""
    last = db.scalar(select(func.max(NewsSource.last_attempt)))
    now = datetime.now(timezone.utc)
    if last is not None:
        last = last if last.tzinfo else last.replace(tzinfo=timezone.utc)
        if now - last < REFRESH_COOLDOWN:
            raise HTTPException(429, "Feeds were read less than a minute ago")
    with httpx.Client(timeout=httpx.Timeout(30.0), follow_redirects=True,
                      headers={"User-Agent": "aegis-security-hub"}) as client:
        result = feeds.refresh(db, client, now=now)
    ip = request.headers.get("x-real-ip") or (request.client.host if request.client else None)
    audit(db, admin.username, "news_refreshed", client_ip=ip, new=result["new"], failed=result["failed"])
    return result
