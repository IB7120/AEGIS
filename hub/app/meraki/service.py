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
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import func, select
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
        asset.role = AssetRole.CAMERA if d.get("productType") == "camera" else AssetRole.STORE_ROUTER
        # The controller's own inventory is trusted: no approval queue for it
        asset.status = ApprovalStatus.APPROVED
        asset.auth_scan_eligible = False
        asset.cpes = [cpe] if cpe else []
        asset.banner_cpes = []     # from Meraki's own inventory, not a banner
        asset.last_seen = now
        asset.last_scan_at = now
        asset.last_scan_error = None if cpe else f"firmware not readable: {d.get('firmware')!r}"
    db.flush()
    out = {"networks": len(nets), "added": added, "updated": updated, "skipped": skipped}
    try:
        out["status_updated"] = sync_status(db, client, org_id, nets)
    except MerakiError as e:
        # Health is a bonus on top of the firmware inventory; a failure here mustn't lose that
        log.warning("Meraki device availability pull failed: %s", e)
        out["status_error"] = str(e)[:300]
    return out


def sync_status(db: Session, client: MerakiClient, org_id: str, nets: dict) -> int:
    """online / offline / alerting / dormant per Meraki device (refreshed by Meraki every 5 min)."""
    now = datetime.now(timezone.utc)
    n = 0
    for d in client.availabilities(org_id):
        net = nets.get(((d.get("network") or {}).get("id")) or "")
        mac = (d.get("mac") or "").upper()
        if net is None or not mac:
            continue
        asset = db.scalars(select(Asset).where(Asset.site_id == _site_for(net), Asset.mac_address == mac)).one_or_none()
        if asset is None:
            continue
        asset.device_status = str(d.get("status") or "")[:16] or None
        asset.device_status_at = now
        n += 1
    db.flush()
    return n


def run_sync(db: Session) -> dict:
    if not (settings.meraki_read_key and settings.meraki_org_id):
        return {"skipped": "MERAKI_API_KEY / MERAKI_ORG_ID not set"}
    client = MerakiClient(settings.meraki_read_key, settings.meraki_base_url)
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
            client_ip: Optional[str] = None,
            policy: Optional[tuple[str, Optional[str], str]] = None) -> QuarantineRequest:
    if req.status != QuarantineStatus.PENDING:
        raise ValueError(f"request is {req.status.value}, not PENDING")
    req.decided_by, req.decided_at = actor, datetime.now(timezone.utc)
    policy, gp, label = policy or _policy()
    req.policy = label
    if req.site_id.startswith(DEMO_PREFIX):
        req.status = QuarantineStatus.APPLIED
        req.result = f"Demo site: no Meraki call made. A real site would get policy '{label}'."
    else:
        req.network_id = _network_for(db, req.site_id)
        try:
            if req.network_id is None:
                raise MerakiError(f"no Meraki network known for site {req.site_id}; run the Meraki sync")
            client = client or MerakiClient(settings.meraki_write_key, settings.meraki_base_url)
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
            client = client or MerakiClient(settings.meraki_write_key, settings.meraki_base_url)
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
    """Kept for the demo seed: the automatic pass, reporting how many requests it filed."""
    r = run_auto_quarantine(db)
    return r["blocked"] + r["dry_run"] + r["proposed"]


# --- Automatic quarantine -----------------------------------------------------

AUTO_TRIGGERS = ("kev", "rogue")
AUTO_ACTOR = "aegis-auto"
BYOD_CLASSES = {"Phone or laptop (BYOD)", "Apple iPhone or iPad", "Phone or tablet"}


def protected_reason(asset: Asset) -> Optional[str]:
    """Why AEGIS may not block this device on its own, or None if it may."""
    from app.gatekeeper.profile import profile
    if is_meraki_asset(asset):
        return "Meraki network gear"
    if asset.mac_address.upper() in {m.upper() for m in settings.quarantine_protected_macs}:
        return "on the protected MAC list"
    role = asset.role.value if asset.role is not None else ""
    if role in settings.quarantine_protected_roles:
        return f"protected role: {role}"
    cls = profile(asset)["device_class"]
    # The hostname is whatever the device announced over DHCP, so it never earns protection,
    # even if an old .env still lists this class
    if cls in settings.quarantine_protected_classes and cls != HOSTNAME_ONLY_CLASS:
        return f"protected device type: {cls} (going by its MAC vendor prefix)"
    return None


HOSTNAME_ONLY_CLASS = "POS device (from hostname)"


def hold_reason(db: Session, asset: Asset, trigger: str, cves: list[str]) -> Optional[str]:
    """Why an automatic block must wait for an admin even though the device isn't protected."""
    hold = timedelta(hours=settings.ip_move_quarantine_hold_hours)
    now = datetime.now(timezone.utc)
    for when, what in ((asset.ip_conflict_at, "its MAC answered on two IPs"),
                       (asset.ip_changed_at, "its IP changed")):
        if when is not None and now - _aware(when) < hold:
            return f"{what} in the last {settings.ip_move_quarantine_hold_hours} h, so the evidence may be a spoofer's"
    if trigger == "kev" and cves and not strong_kev_cves(db, asset, cves):
        return "the only evidence is a network service banner, which whoever holds the IP controls"
    return None


def strong_kev_cves(db: Session, asset: Asset, cves: list[str]) -> list[str]:
    """KEV CVEs backed by something other than an nmap banner: an installed package from a
    credentialed scan, a Windows build, SNMPv3 or the Meraki inventory."""
    from app.vuln_engine.cpe import parse_cpe

    def key(c: str) -> str:
        p = parse_cpe(c)
        return p.to_23() if p else c

    banner = {key(c) for c in (asset.banner_cpes or [])}
    rows = db.scalars(select(Finding).where(
        Finding.asset_id == asset.id, Finding.cve_id.in_(cves), Finding.status == FindingStatus.OPEN)).all()
    return sorted({f.cve_id for f in rows
                   if not (f.package_or_cpe.startswith("cpe:") and key(f.package_or_cpe) in banner)})


def _since(hours: int = 24) -> datetime:
    return datetime.now(timezone.utc) - timedelta(hours=hours)


def _auto_used(db: Session, site_id: Optional[str] = None, trigger: Optional[str] = None) -> int:
    q = select(func.count(QuarantineRequest.id)).where(
        QuarantineRequest.trigger.in_([trigger] if trigger else AUTO_TRIGGERS),
        QuarantineRequest.requested_by == AUTO_ACTOR,
        QuarantineRequest.status.in_([QuarantineStatus.APPLIED, QuarantineStatus.DRY_RUN,
                                      QuarantineStatus.FAILED, QuarantineStatus.RELEASED]),
        QuarantineRequest.requested_at >= _since())
    if site_id is not None:
        q = q.where(QuarantineRequest.site_id == site_id)
    return db.scalar(q) or 0


def _kev_candidates(db: Session) -> list[tuple[Asset, str, str, list[str]]]:
    if not settings.quarantine_propose_kev:
        return []
    rows = db.execute(
        select(Finding.asset_id, Finding.cve_id)
        .join(CveIntel, CveIntel.cve_id == Finding.cve_id)
        .where(Finding.status == FindingStatus.OPEN, CveIntel.in_kev.is_(True))
    ).all()
    by_asset: dict[int, set[str]] = {}
    for asset_id, cve in rows:
        by_asset.setdefault(asset_id, set()).add(cve)
    out = []
    for asset_id, cves in sorted(by_asset.items()):
        asset = db.get(Asset, asset_id)
        if asset is not None and asset.status == ApprovalStatus.APPROVED:
            out.append((asset, "kev", f"Open finding on CISA's Known Exploited list: {', '.join(sorted(cves))}",
                        sorted(cves)))
    return out


def _rogue_candidates(db: Session) -> list[tuple[Asset, str, str, list[str]]]:
    if not settings.quarantine_rogue_vlans:
        return []
    now = datetime.now(timezone.utc)
    assets = db.scalars(select(Asset).where(
        Asset.status.in_([ApprovalStatus.PENDING_APPROVAL, ApprovalStatus.BYOD_PASSIVE_ONLY]),
        Asset.vlan_id.in_(settings.quarantine_rogue_vlans),
        Asset.first_seen <= now - timedelta(minutes=settings.quarantine_rogue_minutes),
        Asset.last_seen >= now - timedelta(hours=1),
    ).order_by(Asset.id)).all()
    return [(a, "rogue", f"Unapproved device on business VLAN {a.vlan_id}", []) for a in assets]


def _already_handled(db: Session, asset: Asset, trigger: str, cves: list[str]) -> bool:
    if open_request(db, asset.id):
        return True
    prior = db.scalars(select(QuarantineRequest).where(QuarantineRequest.asset_id == asset.id)).all()
    for r in prior:
        if r.status == QuarantineStatus.DRY_RUN and _aware(r.requested_at) >= _since():
            return True
        # An admin said no (or released it): don't raise the same thing again
        if r.status in (QuarantineStatus.REJECTED, QuarantineStatus.RELEASED) and (
                trigger == "rogue" or set(r.cve_ids or []) >= set(cves)):
            return True
    return False


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _auto_policy(asset: Asset, trigger: str) -> Optional[tuple[str, Optional[str], str]]:
    """Unapproved phones go to the guest policy when one is set; everything else gets the default."""
    from app.gatekeeper.profile import profile
    gp = settings.meraki_guest_group_policy_id
    if trigger == "rogue" and gp and profile(asset)["device_class"] in BYOD_CLASSES:
        return "Group policy", gp, f"Group policy {gp} (guest)"
    return None


def run_auto_quarantine(db: Session, client: Optional[MerakiClient] = None) -> dict:
    """One pass over KEV findings and unapproved devices on restricted VLANs.

    Returns counts plus 'events': (level, text) pairs to send to Teams/Slack/PagerDuty."""
    mode = settings.quarantine_auto_mode
    out = {"mode": mode, "blocked": 0, "dry_run": 0, "proposed": 0, "failed": 0, "events": []}
    fleet_max = settings.quarantine_auto_fleet_daily_max
    for asset, trigger, reason, cves in _kev_candidates(db) + _rogue_candidates(db):
        if _already_handled(db, asset, trigger, cves):
            continue
        name = f"{asset.hostname or asset.mac_address} ({asset.ip_address}) at {asset.site_id}"
        protected = protected_reason(asset) or hold_reason(db, asset, trigger, cves)
        capped = None
        if mode != "off" and not protected:
            store_max = (settings.quarantine_auto_rogue_store_daily_max if trigger == "rogue"
                         else settings.quarantine_auto_store_daily_max)
            if _auto_used(db) >= fleet_max:
                capped = f"fleet limit of {fleet_max} automatic blocks in 24 h reached"
            elif _auto_used(db, asset.site_id, trigger) >= store_max:
                capped = f"store limit of {store_max} automatic {trigger} blocks in 24 h reached"
        if mode == "off" or protected or capped:
            req = request_quarantine(db, asset, reason + (f". Not blocked automatically: {protected or capped}"
                                                          if protected or capped else ""), AUTO_ACTOR, cves)
            req.trigger = trigger
            out["proposed"] += 1
            if protected or capped:
                out["events"].append(("urgent", f"[APPROVAL NEEDED] {name}: {reason}. "
                                                 f"Not blocked automatically ({protected or capped})."))
            continue
        req = request_quarantine(db, asset, reason, AUTO_ACTOR, cves)
        req.trigger = trigger
        policy = _auto_policy(asset, trigger)
        if mode == "dry_run":
            label = policy[2] if policy else _policy()[2]
            req.status = QuarantineStatus.DRY_RUN
            req.policy = label
            req.result = f"Dry run: would have set policy '{label}'. Nothing sent to Meraki."
            audit(db, AUTO_ACTOR, "quarantine_dry_run", f"asset:{asset.id}", request_id=req.id, reason=reason)
            out["dry_run"] += 1
            out["events"].append(("info", f"[DRY RUN] Would have quarantined {name}: {reason}."))
            continue
        approve(db, req, AUTO_ACTOR, client=client, policy=policy)
        if req.status == QuarantineStatus.APPLIED:
            out["blocked"] += 1
            out["events"].append(("urgent", f"[QUARANTINED] {name}: {reason}. Policy: {req.policy}. "
                                            f"Release it on the Quarantine page if this is wrong."))
        else:
            out["failed"] += 1
            out["events"].append(("urgent", f"[QUARANTINE FAILED] {name}: {req.result}"))
    db.flush()
    return out


def notify_quarantine(client, events: list[tuple[str, str]]) -> int:
    """Teams/Slack for every event; PagerDuty for blocks, failures and approvals it needs."""
    from app.alerts.dispatch import PAGERDUTY_URL, _post, slack_text, teams_payload
    if not events:
        return 0
    lines = [text for _, text in events]
    sent = 0
    if settings.teams_webhook_url:
        sent += _post(client, settings.teams_webhook_url, teams_payload(lines, "AEGIS: quarantine"), "Teams")
    if settings.slack_webhook_url:
        sent += _post(client, settings.slack_webhook_url, slack_text("*AEGIS quarantine*", lines), "Slack")
    if settings.pagerduty_routing_key:
        for level, text in events:
            if level == "urgent":
                sent += _post(client, PAGERDUTY_URL, {
                    "routing_key": settings.pagerduty_routing_key, "event_action": "trigger",
                    "payload": {"summary": text[:1024], "source": "aegis-hub", "severity": "critical"},
                }, "PagerDuty")
    return sent
