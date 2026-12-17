"""Meraki firmware inventory and approved quarantine.

Firmware: every switch (MS), access point (MR), security appliance (MX) and the rest
comes back from the Dashboard API with its running firmware, e.g. "wireless-29-5-1" or
"switch-16-4". AEGIS turns that into a CPE such as
cpe:2.3:o:cisco:meraki_mr_firmware:29.5.1 and stores the device as an approved asset.
The normal nightly cycle then fetches NVD ranges for that CPE and matches it like any
other device. Meraki assets are never nmap- or SSH-scanned: the cloud API is the
inventory.

Quarantine: a request (from an admin, or proposed by the cycle for KEV findings) sits
PENDING until an admin approves it. Only then does AEGIS change the client's policy in
Meraki, to Blocked or to a quarantine group policy. DEMO- sites never call Meraki.
"""
import logging
import re
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import (
    ApprovalStatus, Asset, AssetRole, CveIntel, Finding, FindingStatus, MerakiNetwork,
    QuarantineRequest, QuarantineStatus, audit,
)
from app.meraki.client import MerakiClient, MerakiError

log = logging.getLogger("dcc.meraki")

MERAKI_OS_PREFIX = "Cisco Meraki"
DEMO_PREFIX = "DEMO-"
# Dashboard productType -> model family used in NVD's Meraki firmware CPE names
FAMILY = {"appliance": "mx", "switch": "ms", "wireless": "mr", "camera": "mv",
          "cellularGateway": "mg", "sensor": "mt"}
_VERSION = re.compile(r"(\d+(?:[.\-]\d+)+)")


def firmware_version(firmware: Optional[str]) -> Optional[str]:
    """'wireless-29-5-1' -> '29.5.1', 'switch-16-4' -> '16.4', 'MX 18.107.2' -> '18.107.2'.
    None for 'Not running configured version' and other text without a version."""
    if not firmware:
        return None
    found = _VERSION.findall(firmware)
    return found[-1].replace("-", ".") if found else None


def firmware_cpe(product_type: Optional[str], firmware: Optional[str]) -> Optional[str]:
    family = FAMILY.get(product_type or "")
    version = firmware_version(firmware)
    if not family or not version:
        return None
    return f"cpe:2.3:o:cisco:meraki_{family}_firmware:{version}:*:*:*:*:*:*:*"


def is_meraki_asset(asset: Asset) -> bool:
    return (asset.os_family or "").startswith(MERAKI_OS_PREFIX)


def _site_for(network: dict) -> str:
    return settings.meraki_network_sites.get(network["id"]) or network["name"]


def sync_devices(db: Session, client: MerakiClient, org_id: str) -> dict:
    """Pull networks and devices; upsert one asset per Meraki device (by site + MAC)."""
    nets = {n["id"]: n for n in client.networks(org_id)}
    for n in nets.values():
        row = db.get(MerakiNetwork, n["id"]) or MerakiNetwork(network_id=n["id"])
        row.org_id, row.name, row.site_id = org_id, n["name"], _site_for(n)
        db.merge(row)
    added = updated = skipped = 0
    now = datetime.now(timezone.utc)
    for d in client.devices(org_id):
        net = nets.get(d.get("networkId") or "")
        mac = (d.get("mac") or "").upper()
        if net is None or not mac:
            skipped += 1
            continue
        site = _site_for(net)
        cpe = firmware_cpe(d.get("productType"), d.get("firmware"))
        asset = db.scalars(select(Asset).where(Asset.site_id == site, Asset.mac_address == mac)).one_or_none()
        if asset is None:
            asset = Asset(site_id=site, mac_address=mac, first_seen=now)
            db.add(asset)
            added += 1
        else:
            updated += 1
        asset.ip_address = d.get("lanIp") or asset.ip_address or "0.0.0.0"
        asset.hostname = d.get("name") or d.get("serial")
        asset.os_family = f"{MERAKI_OS_PREFIX} {d.get('model') or ''}".strip()
        asset.os_release = d.get("firmware")
        asset.role = AssetRole.STORE_ROUTER
        # The controller's own inventory is trusted: no approval queue for it
        asset.status = ApprovalStatus.APPROVED
        asset.auth_scan_eligible = False
        asset.cpes = [cpe] if cpe else []
        asset.last_seen = now
        asset.last_scan_at = now
        asset.last_scan_error = None if cpe else f"firmware not readable: {d.get('firmware')!r}"
    db.flush()
    return {"networks": len(nets), "added": added, "updated": updated, "skipped": skipped}


def run_sync(db: Session) -> dict:
    if not (settings.meraki_api_key and settings.meraki_org_id):
        return {"skipped": "MERAKI_API_KEY / MERAKI_ORG_ID not set"}
    client = MerakiClient(settings.meraki_api_key, settings.meraki_base_url)
    return sync_devices(db, client, settings.meraki_org_id)


# --- Quarantine ---------------------------------------------------------------

def open_request(db: Session, asset_id: int) -> Optional[QuarantineRequest]:
    return db.scalars(select(QuarantineRequest).where(
        QuarantineRequest.asset_id == asset_id,
        QuarantineRequest.status.in_([QuarantineStatus.PENDING, QuarantineStatus.APPLIED]),
    )).first()


def request_quarantine(db: Session, asset: Asset, reason: str, actor: str,
                       cve_ids: Optional[list[str]] = None) -> QuarantineRequest:
    existing = open_request(db, asset.id)
    if existing is not None:
        return existing
    req = QuarantineRequest(asset_id=asset.id, site_id=asset.site_id, mac_address=asset.mac_address,
                            reason=reason, cve_ids=cve_ids or [], requested_by=actor,
                            status=QuarantineStatus.PENDING)
    db.add(req)
    db.flush()
    audit(db, actor, "quarantine_requested", f"asset:{asset.id}", request_id=req.id, reason=reason)
    return req


def _network_for(db: Session, site_id: str) -> Optional[str]:
    return db.scalars(select(MerakiNetwork.network_id).where(MerakiNetwork.site_id == site_id)
                      .order_by(MerakiNetwork.network_id)).first()


def _policy() -> tuple[str, Optional[str], str]:
    gp = settings.meraki_quarantine_group_policy_id
    if gp:
        return "Group policy", gp, f"Group policy {gp}"
    return "Blocked", None, "Blocked"


def approve(db: Session, req: QuarantineRequest, actor: str, client: Optional[MerakiClient] = None,
            client_ip: Optional[str] = None) -> QuarantineRequest:
    if req.status != QuarantineStatus.PENDING:
        raise ValueError(f"request is {req.status.value}, not PENDING")
    req.decided_by, req.decided_at = actor, datetime.now(timezone.utc)
    policy, gp, label = _policy()
    req.policy = label
    if req.site_id.startswith(DEMO_PREFIX):
        req.status = QuarantineStatus.APPLIED
        req.result = f"Demo site: no Meraki call made. A real site would get policy '{label}'."
    else:
        req.network_id = _network_for(db, req.site_id)
        try:
            if req.network_id is None:
                raise MerakiError(f"no Meraki network known for site {req.site_id}; run the Meraki sync")
            client = client or MerakiClient(settings.meraki_api_key, settings.meraki_base_url)
            answer = client.set_client_policy(req.network_id, req.mac_address, policy, gp)
            req.status = QuarantineStatus.APPLIED
            req.result = f"Meraki set devicePolicy={answer.get('devicePolicy', policy)}"
        except MerakiError as e:
            req.status = QuarantineStatus.FAILED
            req.result = str(e)[:1000]
    audit(db, actor, "quarantine_approved", f"asset:{req.asset_id}", client_ip,
          request_id=req.id, outcome=req.status.value, result=req.result)
    return req


def reject(db: Session, req: QuarantineRequest, actor: str, client_ip: Optional[str] = None) -> QuarantineRequest:
    if req.status != QuarantineStatus.PENDING:
        raise ValueError(f"request is {req.status.value}, not PENDING")
    req.status, req.decided_by, req.decided_at = QuarantineStatus.REJECTED, actor, datetime.now(timezone.utc)
    audit(db, actor, "quarantine_rejected", f"asset:{req.asset_id}", client_ip, request_id=req.id)
    return req


def release(db: Session, req: QuarantineRequest, actor: str, client: Optional[MerakiClient] = None,
            client_ip: Optional[str] = None) -> QuarantineRequest:
    if req.status not in (QuarantineStatus.APPLIED, QuarantineStatus.FAILED):
        raise ValueError(f"request is {req.status.value}; only applied or failed requests can be released")
    if req.status == QuarantineStatus.APPLIED and not req.site_id.startswith(DEMO_PREFIX):
        try:
            client = client or MerakiClient(settings.meraki_api_key, settings.meraki_base_url)
            client.set_client_policy(req.network_id, req.mac_address, "Normal")
        except MerakiError as e:
            audit(db, actor, "quarantine_release_failed", f"asset:{req.asset_id}", client_ip,
                  request_id=req.id, error=str(e)[:300])
            raise
    req.status = QuarantineStatus.RELEASED
    req.result = (req.result or "") + f" | released by {actor}"
    audit(db, actor, "quarantine_released", f"asset:{req.asset_id}", client_ip, request_id=req.id)
    return req


def propose_for_kev(db: Session) -> int:
    """Propose (not apply) quarantine for approved devices with an open KEV-listed finding."""
    if not settings.quarantine_propose_kev:
        return 0
    rows = db.execute(
        select(Finding.asset_id, Finding.cve_id)
        .join(CveIntel, CveIntel.cve_id == Finding.cve_id)
        .where(Finding.status == FindingStatus.OPEN, CveIntel.in_kev.is_(True))
    ).all()
    by_asset: dict[int, set[str]] = {}
    for asset_id, cve in rows:
        by_asset.setdefault(asset_id, set()).add(cve)
    made = 0
    for asset_id, cves in by_asset.items():
        asset = db.get(Asset, asset_id)
        if (asset is None or asset.status != ApprovalStatus.APPROVED or is_meraki_asset(asset)
                or open_request(db, asset_id)):
            continue
        # A request this device already had rejected for the same CVEs is not raised again
        rejected = db.scalars(select(QuarantineRequest).where(
            QuarantineRequest.asset_id == asset_id,
            QuarantineRequest.status == QuarantineStatus.REJECTED)).all()
        if any(set(r.cve_ids or []) >= cves for r in rejected):
            continue
        request_quarantine(db, asset, f"Open finding on CISA's Known Exploited list: {', '.join(sorted(cves))}",
                           "aegis", sorted(cves))
        made += 1
    return made
