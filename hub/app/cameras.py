"""Security cameras across the fleet: what's there, whether it's recording, where it sits.

Two kinds of camera:
  Meraki MV        read from the Meraki Dashboard API (firmware, and online/offline from
                   the device availability feed). Firmware is matched to NVD like any
                   other Meraki gear.
  Other IP cameras Hikvision, Dahua, Axis, Hanwha and the rest, found by the store agents
                   and recognised by the MAC vendor prefix, or approved with the Security
                   Camera role. AEGIS has no console for these, so "online" means a store
                   agent saw the camera within CAMERA_OFFLINE_MINUTES.

Checks raised in Overwatch (rules.py calls camera_gaps):
  camera_offline     camera dark: Meraki says offline/alerting, or no agent has seen it
  camera_wrong_vlan  camera on a VLAN outside CAMERA_VLANS: a cheap camera with a
                     known-bad web server sitting next to the tills
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import AssetRole, Asset, CveIntel, Finding, FindingStatus, VlanChange

MERAKI_CAMERA_PREFIX = "Cisco Meraki MV"
CAMERA_CLASS = "IP camera"
DEMO_PREFIX = "DEMO-"
# A camera that has been dark this long is probably unplugged for good or replaced; it stays
# on the camera list but stops nagging in Overwatch
FORGET_AFTER = timedelta(days=30)
# Used by DEMO- stores when VLAN_PROFILES is empty, so the demo shows VLAN moves without
# anyone inventing VLAN numbers for a real store. Matches the demo seed's addressing.
DEMO_VLAN_PROFILES = {"Servers": 10, "POS & back office": 20, "Printers": 30, "Staff devices": 40,
                      "Cameras": 50, "Guest": 99}


def vlan_profiles(site_id: str) -> dict[str, int]:
    if settings.vlan_profiles:
        return dict(settings.vlan_profiles)
    return dict(DEMO_VLAN_PROFILES) if site_id.startswith(DEMO_PREFIX) else {}


def camera_vlans(site_id: str) -> list[int]:
    if settings.camera_vlans:
        return list(settings.camera_vlans)
    return sorted({v for k, v in vlan_profiles(site_id).items() if "camera" in k.lower()})


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def is_camera(asset: Asset, device_class: Optional[str] = None) -> bool:
    if asset.role == AssetRole.CAMERA or (asset.os_family or "").startswith(MERAKI_CAMERA_PREFIX):
        return True
    if device_class is None:
        from app.gatekeeper.profile import profile
        device_class = profile(asset)["device_class"]
    return device_class == CAMERA_CLASS


def health(asset: Asset, now: Optional[datetime] = None) -> str:
    """online, offline, alerting or dormant (Meraki's words), or online/offline from agent sightings."""
    now = now or datetime.now(timezone.utc)
    if asset.device_status:
        return asset.device_status
    seen = _aware(asset.last_seen)
    if seen is None or now - seen > timedelta(minutes=settings.camera_offline_minutes):
        return "offline"
    return "online"


def cameras(db: Session, site_id: Optional[str] = None) -> list[Asset]:
    from app.gatekeeper.profile import profile
    q = select(Asset).order_by(Asset.site_id, Asset.hostname, Asset.id)
    if site_id:
        q = q.where(Asset.site_id == site_id)
    return [a for a in db.scalars(q).all() if is_camera(a, profile(a)["device_class"])]


def camera_rows(db: Session, site_id: Optional[str] = None) -> list[dict]:
    from app.gatekeeper.profile import profile
    now = datetime.now(timezone.utc)
    cams = cameras(db, site_id)
    ids = [a.id for a in cams]
    counts: dict[int, tuple[int, int]] = {}
    if ids:
        rows = db.execute(
            select(Finding.asset_id, func.count(Finding.id), func.count(CveIntel.cve_id))
            .outerjoin(CveIntel, (CveIntel.cve_id == Finding.cve_id) & CveIntel.in_kev.is_(True))
            .where(Finding.asset_id.in_(ids), Finding.status == FindingStatus.OPEN)
            .group_by(Finding.asset_id)).all()
        counts = {r[0]: (r[1], r[2]) for r in rows}
        moves = {m.asset_id: m for m in db.scalars(select(VlanChange).where(
            VlanChange.asset_id.in_(ids), VlanChange.status.in_(["PENDING", "APPLIED", "FAILED"]))
            .order_by(VlanChange.id))}
    else:
        moves = {}
    out = []
    for a in cams:
        p = profile(a)
        meraki = (a.os_family or "").startswith(MERAKI_CAMERA_PREFIX)
        allowed = camera_vlans(a.site_id)
        findings, kev = counts.get(a.id, (0, 0))
        m = moves.get(a.id)
        out.append({
            "asset_id": a.id, "site_id": a.site_id, "hostname": a.hostname, "ip_address": a.ip_address,
            "mac_address": a.mac_address, "vlan_id": a.vlan_id,
            "source": "meraki" if meraki else "agent",
            "make": a.os_family.removeprefix("Cisco Meraki ").strip() if meraki else (p["vendor"] or "Unknown vendor"),
            "model": a.os_family.removeprefix("Cisco Meraki ").strip() if meraki else None,
            "firmware": a.os_release,
            "approval": a.status.value if a.status else None,
            "health": health(a, now),
            "health_source": "meraki" if a.device_status else "agent",
            "last_seen": a.last_seen.isoformat() if a.last_seen else None,
            "open_findings": findings, "kev_findings": kev,
            "camera_vlans": allowed,
            "wrong_vlan": bool(allowed) and a.vlan_id is not None and a.vlan_id not in allowed,
            "vlan_change": ({"id": m.id, "status": m.status, "to_vlan": m.to_vlan, "to_label": m.to_label}
                            if m else None),
        })
    return out


def summary(rows: list[dict]) -> dict:
    return {
        "total": len(rows),
        "online": sum(r["health"] == "online" for r in rows),
        "offline": sum(r["health"] in ("offline", "alerting", "dormant") for r in rows),
        "wrong_vlan": sum(r["wrong_vlan"] for r in rows),
        "with_kev": sum(r["kev_findings"] > 0 for r in rows),
        "with_findings": sum(r["open_findings"] > 0 for r in rows),
        "sites": len({r["site_id"] for r in rows}),
    }


def camera_gaps(db: Session, site_id: Optional[str] = None, now: Optional[datetime] = None) -> list[dict]:
    """Overwatch items for cameras. Same shape as rules.Gap.as_dict()."""
    now = now or datetime.now(timezone.utc)
    out = []
    for r in camera_rows(db, site_id):
        seen = _aware(datetime.fromisoformat(r["last_seen"])) if r["last_seen"] else None
        base = dict(site_id=r["site_id"], hostname=r["hostname"], mac_address=r["mac_address"],
                    asset_id=r["asset_id"], seen_by={"aegis": True, "sentinelone": False, "ninjaone": False},
                    cve_ids=[])
        name = r["hostname"] or r["mac_address"]
        forgotten = r["health_source"] == "agent" and (seen is None or now - seen > FORGET_AFTER)
        if r["health"] in ("offline", "alerting") and not forgotten:
            if r["health_source"] == "meraki":
                detail = f"Meraki reports {name} ({r['make']}) as {r['health']}."
            else:
                detail = (f"No store agent has seen {name} ({r['make']}) for more than "
                          f"{settings.camera_offline_minutes} minutes.")
            out.append(dict(
                rule="camera_offline", severity="MEDIUM",
                title=f"Camera {'not recording' if r['health'] == 'offline' else 'reporting a fault'}",
                detail=detail + " A dark camera is a gap in the store's footage until someone notices.",
                next_step="Ask the store to check the camera's cable and PoE port. If it was removed on purpose, retire it in AEGIS.",
                **base))
        if r["wrong_vlan"] and r["approval"] != "BLOCKED_EXCLUDED":
            out.append(dict(
                rule="camera_wrong_vlan", severity="HIGH",
                title="Camera on the wrong VLAN",
                detail=(f"{name} ({r['make']}) is on VLAN {r['vlan_id']}, not the camera VLAN "
                        f"({', '.join(map(str, r['camera_vlans']))}). Cameras run old web servers and get "
                        "taken over; on a business VLAN a hijacked camera can reach the tills."),
                next_step=f"Move it to VLAN {r['camera_vlans'][0]} from the Cameras page (one click, then an admin approves).",
                **base))
    return out
