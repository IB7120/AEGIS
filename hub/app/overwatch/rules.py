"""Cross-checks between AEGIS's own store inventory and the vendor consoles.

Each rule fires only where two sources disagree or one leaves a gap the others can see.
Gaps are computed on request from the current rows, so a fixed problem disappears on the
next pull without any state to clean up.

Rule IDs match the plan doc:
  no_edr          approved PC or till on the network with no SentinelOne agent
  edr_silent      SentinelOne agent quiet for 72 h while the device is still on the network
  kev_unpatched   NinjaOne patch pending or failed 7+ days, and it fixes a CISA KEV CVE
  unmanaged       unapproved device that neither SentinelOne nor NinjaOne knows
  not_on_network  device in NinjaOne that no AEGIS store agent has seen
  camera_offline, camera_wrong_vlan   security cameras (see app/cameras.py)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import Advisory, ApprovalStatus, Asset, AssetRole, CveIntel
from app.overwatch.models import VendorDevice

EDR_ROLES = {AssetRole.WORKSTATION, AssetRole.POS_BOH}
EDR_SILENT_AFTER = timedelta(hours=72)
STILL_ON_NETWORK = timedelta(hours=24)
PATCH_OVERDUE_AFTER = timedelta(days=7)
OPEN_PATCH_STATUSES = {"FAILED", "MANUAL", "APPROVED", "PENDING"}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass
class Gap:
    rule: str
    severity: str
    site_id: str
    title: str
    detail: str
    next_step: str
    hostname: Optional[str] = None
    mac_address: Optional[str] = None
    asset_id: Optional[int] = None
    seen_by: Dict[str, bool] = field(default_factory=dict)
    cve_ids: List[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {**self.__dict__}


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _norm_mac(mac: Optional[str]) -> str:
    return (mac or "").upper().replace("-", ":")


def _norm_host(name: Optional[str]) -> str:
    return (name or "").split(".")[0].strip().lower()


class _Index:
    """Vendor rows for one source, looked up by (site, MAC) first, then (site, hostname)."""

    def __init__(self, rows: Iterable[VendorDevice]):
        self.rows = list(rows)
        self.by_mac = {(r.site_id, _norm_mac(r.mac_address)): r for r in self.rows if r.mac_address}
        self.by_host = {(r.site_id, _norm_host(r.hostname)): r for r in self.rows if r.hostname}

    def find(self, asset: Asset) -> Optional[VendorDevice]:
        hit = self.by_mac.get((asset.site_id, _norm_mac(asset.mac_address)))
        if hit is None and asset.hostname:
            hit = self.by_host.get((asset.site_id, _norm_host(asset.hostname)))
        return hit


def _kev_cves_for_kb(db: Session, kb: str) -> List[str]:
    """CVEs a Windows KB fixes (from the MSRC advisories the pipeline stores as
    "KB<number>/<CVE>"), kept only if they're on the CISA KEV list."""
    kb = kb.upper().removeprefix("KB")
    cves = set()
    for adv in db.scalars(select(Advisory).where(Advisory.advisory_id.like(f"%KB{kb}/%"))):
        cves.update(adv.cve_ids or [])
    if not cves:
        return []
    kev = db.scalars(select(CveIntel.cve_id).where(CveIntel.cve_id.in_(cves), CveIntel.in_kev.is_(True))).all()
    return sorted(kev)


def compute_gaps(db: Session, site_id: Optional[str] = None, now: Optional[datetime] = None) -> List[dict]:
    now = now or datetime.now(timezone.utc)
    q_assets = select(Asset)
    q_vendor = select(VendorDevice)
    if site_id:
        q_assets = q_assets.where(Asset.site_id == site_id)
        q_vendor = q_vendor.where(VendorDevice.site_id == site_id)
    assets = db.scalars(q_assets).all()
    vendor = db.scalars(q_vendor).all()
    s1 = _Index(r for r in vendor if r.source == "sentinelone")
    ninja = _Index(r for r in vendor if r.source == "ninjaone")
    gaps: List[Gap] = []
    matched_ninja: set[int] = set()

    for a in assets:
        s1_row, ninja_row = s1.find(a), ninja.find(a)
        if ninja_row is not None:
            matched_ninja.add(ninja_row.id)
        seen_by = {"aegis": True, "sentinelone": s1_row is not None, "ninjaone": ninja_row is not None}
        base = dict(site_id=a.site_id, hostname=a.hostname, mac_address=a.mac_address, asset_id=a.id, seen_by=seen_by)
        last_seen = _aware(a.last_seen)
        on_network = last_seen is not None and now - last_seen <= STILL_ON_NETWORK

        if a.status == ApprovalStatus.APPROVED and a.role in EDR_ROLES and s1_row is None:
            till = a.role == AssetRole.POS_BOH
            gaps.append(Gap(
                rule="no_edr", severity="CRITICAL" if till else "HIGH",
                title=f"{'Till back-office PC' if till else 'Store PC'} has no SentinelOne agent",
                detail=(f"AEGIS saw {a.hostname or a.mac_address} on the store network "
                        f"{'and NinjaOne manages it, ' if ninja_row else ''}but SentinelOne has no agent with this MAC or hostname."),
                next_step="Install the SentinelOne agent from the console, or confirm the device was replaced and retire it in AEGIS.",
                **base))

        if s1_row is not None and on_network:
            s1_seen = _aware(s1_row.last_seen)
            if s1_seen is None or now - s1_seen > EDR_SILENT_AFTER:
                days = (now - s1_seen).days if s1_seen else None
                gaps.append(Gap(
                    rule="edr_silent", severity="HIGH",
                    title="SentinelOne agent has stopped reporting",
                    detail=(f"The agent last checked in {f'{days} days ago' if days is not None else 'never'}, "
                            f"but AEGIS saw the device on the network in the last 24 hours."),
                    next_step="Check the agent service on the PC; a stopped or uninstalled agent looks like a PC that's switched off.",
                    **base))

        if ninja_row is not None:
            for p in (ninja_row.data or {}).get("patches", []):
                status = str(p.get("status", "")).upper()
                since = p.get("since")
                if status not in OPEN_PATCH_STATUSES or not since:
                    continue
                since_dt = _aware(datetime.fromisoformat(since))
                if now - since_dt < PATCH_OVERDUE_AFTER:
                    continue
                kev = _kev_cves_for_kb(db, str(p.get("kb", "")))
                if not kev:
                    continue
                days = (now - since_dt).days
                gaps.append(Gap(
                    rule="kev_unpatched", severity="CRITICAL",
                    title=f"KB{str(p['kb']).upper().removeprefix('KB')} {status.lower()} for {days} days; it fixes an exploited bug",
                    detail=(f"NinjaOne lists the patch as {status} since {since[:10]}. It fixes {', '.join(kev)}, "
                            f"which CISA lists as exploited in the wild."),
                    next_step="Retry the patch in NinjaOne now; if it fails again, check free disk space and the Windows Update log on the PC.",
                    cve_ids=kev, **base))

        if a.status == ApprovalStatus.PENDING_APPROVAL and s1_row is None and ninja_row is None:
            gaps.append(Gap(
                rule="unmanaged", severity="HIGH",
                title="Unapproved device that no management tool knows",
                detail=(f"{a.hostname or a.mac_address} is on VLAN {a.vlan_id if a.vlan_id is not None else 'unknown'}, "
                        "isn't approved in AEGIS, and neither SentinelOne nor NinjaOne has a record of it."),
                next_step="Ask the store who plugged it in. Approve it in the queue if it belongs, or block its switch port if it doesn't.",
                **base))

    for r in ninja.rows:
        if r.id in matched_ninja:
            continue
        gaps.append(Gap(
            rule="not_on_network", severity="MEDIUM", site_id=r.site_id, hostname=r.hostname,
            mac_address=r.mac_address, seen_by={"aegis": False, "sentinelone": s1.by_host.get((r.site_id, _norm_host(r.hostname))) is not None, "ninjaone": True},
            title="In NinjaOne but not seen on the store network",
            detail=f"NinjaOne still lists {r.hostname or r.external_id} at this store; no AEGIS agent has seen it.",
            next_step="Find the device or retire it in NinjaOne so it stops counting as managed.",
        ))

    from app.cameras import camera_gaps
    gaps.extend(Gap(**g) for g in camera_gaps(db, site_id=site_id, now=now))

    gaps.sort(key=lambda g: (SEVERITY_ORDER.get(g.severity, 9), g.site_id, g.hostname or ""))
    return [g.as_dict() for g in gaps]


def source_health(db: Session) -> List[dict]:
    out = []
    for src in ("sentinelone", "ninjaone"):
        rows = db.scalars(select(VendorDevice).where(VendorDevice.source == src)).all()
        pulled = [_aware(r.pulled_at) for r in rows if r.pulled_at]
        out.append({"source": src, "devices": len(rows),
                    "last_pull": max(pulled).isoformat() if pulled else None})
    return out
