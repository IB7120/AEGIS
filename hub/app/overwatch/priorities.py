"""One ranked list of what to fix first, across every source AEGIS watches.

Sources folded in:
  AEGIS scans       open fleet alerts from the nightly cycle (packages, Windows builds, routers)
  Meraki firmware   the same alerts where every affected device is Meraki gear
  Tool gaps         SentinelOne / NinjaOne cross-checks (rules.py)
  News              stories naming an item's CVE are attached to it; they don't rank on their own

Ranking: the alert's composite risk score (KEV, EPSS, exposure, criticality, vendor floor)
for vulnerabilities; a fixed score per tier for tool gaps, set so a till with no EDR sits
with the KEV items and a stale NinjaOne record sits below every real vulnerability.
Ties go to KEV, then to the item touching more stores.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import AlertStatus, Asset, FleetAlert
from app.news.models import NewsItem
from app.overwatch.rules import compute_gaps

GAP_SCORE = {"CRITICAL": 85.0, "HIGH": 65.0, "MEDIUM": 40.0, "LOW": 15.0}
NEWS_DAYS = 30
MERAKI_PREFIX = "Cisco Meraki"


def _news_by_cve(db: Session) -> dict[str, list[dict]]:
    since = datetime.now(timezone.utc) - timedelta(days=NEWS_DAYS)
    out: dict[str, list[dict]] = defaultdict(list)
    rows = db.scalars(select(NewsItem).where(NewsItem.published_at >= since)
                      .order_by(NewsItem.published_at.desc())).all()
    for n in rows:
        for cve in n.cve_ids or []:
            if len(out[cve]) < 3:
                out[cve].append({"title": n.title, "url": n.url, "source": n.source,
                                 "published_at": n.published_at.isoformat() if n.published_at else None})
    return out


def _alert_source(alert: FleetAlert, assets: dict[int, Asset]) -> str:
    gear = [assets.get(i) for i in alert.affected_asset_ids or []]
    gear = [a for a in gear if a is not None]
    if gear and all((a.os_family or "").startswith(MERAKI_PREFIX) for a in gear):
        return "meraki"
    return "aegis"


def _merge_by_cve(items: list[dict]) -> list[dict]:
    """The hub raises one alert per CVE and device role; a priority list wants one row
    per CVE, carrying the worst score and every store and role it touches."""
    merged: dict[str, dict] = {}
    for it in items:
        k = it["cve_ids"][0] if it["cve_ids"] else it["key"]
        cur = merged.get(k)
        if cur is None:
            merged[k] = {**it, "roles": [it["role"]], "alert_ids": [it["alert_id"]]}
            continue
        worst = it if it["score"] > cur["score"] else cur
        cur.update({f: worst[f] for f in ("severity", "score", "next_step", "patch_available", "key")})
        cur["site_ids"] = sorted(set(cur["site_ids"]) | set(it["site_ids"]))
        cur["devices"] += it["devices"]
        cur["roles"].append(it["role"])
        cur["alert_ids"].append(it["alert_id"])
        cur["packages"] = sorted(set(cur["packages"]) | set(it["packages"]))
        cur["kev"] = cur["kev"] or it["kev"]
        if it["source"] != cur["source"]:
            cur["source"] = "aegis"
    for m in merged.values():
        m["roles"] = sorted(set(m["roles"]))
        m.pop("role", None)
        m.pop("alert_id", None)
    return list(merged.values())


def ranked(db: Session, site_id: Optional[str] = None) -> list[dict]:
    news = _news_by_cve(db)
    alerts = db.scalars(select(FleetAlert).where(FleetAlert.status != AlertStatus.RESOLVED)).all()
    ids = {i for a in alerts for i in (a.affected_asset_ids or [])}
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.id.in_(ids)))} if ids else {}

    items: list[dict] = []
    for a in alerts:
        sites = sorted(a.affected_site_ids or [])
        if site_id and site_id not in sites:
            continue
        payload = a.remediation_payload or {}
        cves = [a.cve_id] if a.cve_id else []
        items.append({
            "key": f"alert-{a.id}",
            "kind": "vulnerability",
            "source": _alert_source(a, assets),
            "severity": a.severity,
            "score": round(float(a.composite_risk_score or 0), 1),
            "title": a.headline or a.title,
            "detail": a.title,
            "cve_ids": cves,
            "kev": bool(a.in_cisa_kev),
            "epss": float(a.epss_score or 0),
            "patch_available": a.patch_available,
            "site_ids": sites,
            "devices": len(a.affected_asset_ids or []),
            "role": a.generic_asset_role,
            "packages": a.packages or [],
            "status": a.status.value if a.status else None,
            "next_step": payload.get("executive_summary") or (
                "No vendor patch yet: isolate or restrict the affected devices until one ships."
                if a.patch_available is False else "Apply the vendor fix listed on the alert."),
            "news": [n for c in cves for n in news.get(c, [])],
            "alert_id": a.id,
        })

    items = _merge_by_cve(items)

    for g in compute_gaps(db, site_id=site_id):
        items.append({
            "key": f"gap-{g['rule']}-{g['site_id']}-{g['asset_id'] or g['hostname'] or g['mac_address']}",
            "kind": "tool_gap",
            "source": "crosscheck",
            "rule": g["rule"],
            "severity": g["severity"],
            "score": GAP_SCORE.get(g["severity"], 15.0) + (10.0 if g["cve_ids"] else 0.0),
            "title": g["title"],
            "detail": g["detail"],
            "cve_ids": g["cve_ids"],
            "kev": bool(g["cve_ids"]),
            "epss": 0.0,
            "patch_available": None,
            "site_ids": [g["site_id"]],
            "devices": 1,
            "device": {"hostname": g["hostname"], "mac_address": g["mac_address"], "asset_id": g["asset_id"]},
            "seen_by": g["seen_by"],
            "next_step": g["next_step"],
            "news": [n for c in g["cve_ids"] for n in news.get(c, [])],
        })

    items.sort(key=lambda i: (-i["score"], not i["kev"], -len(i["site_ids"]), i["title"]))
    for n, item in enumerate(items, start=1):
        item["rank"] = n
    return items
