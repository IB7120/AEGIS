"""Move a wired device to another VLAN by changing its Meraki switch port.

Flow, same as quarantine: an analyst asks (device + a named VLAN from VLAN_PROFILES), a full
admin approves, and only then does AEGIS talk to Meraki:

  1. find the client in the store's Meraki network: which switch, which port
  2. read the port: it must be an access port, and the device must be alone on it
  3. record the port's current VLAN, then set the new one
  4. Revert puts the recorded VLAN back, but only if nobody has changed the port since

What it refuses, and why:
  - Meraki gear itself. Its ports are uplinks; moving one cuts off a whole store.
  - Wireless clients. Their VLAN comes from the SSID or a group policy, not a port.
  - Trunk, stack and routed ports. Changing the native VLAN of a trunk moves every device
    behind it.
  - A port with other devices seen on it in the last 24 hours (a desk switch or a phone
    with a PC behind it). Moving the port would move them too.
  - Any VLAN that isn't in VLAN_PROFILES, so a typo can't strand a till on a VLAN that
    doesn't exist.

DEMO- sites never call Meraki.
"""
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cameras import vlan_profiles
from app.config import settings
from app.database import Asset, MerakiNetwork, VlanChange, audit
from app.meraki.client import MerakiClient, MerakiError
from app.meraki.service import DEMO_PREFIX, is_meraki_asset

OPEN = ("PENDING", "APPLIED", "FAILED")
ACCESS_PORT = "access"


class VlanRefused(ValueError):
    """The request breaks a rule above; nothing was sent to Meraki."""


def label_for(site_id: str, vlan: int) -> Optional[str]:
    for name, v in vlan_profiles(site_id).items():
        if v == vlan:
            return name
    return None


def open_change(db: Session, asset_id: int) -> Optional[VlanChange]:
    return db.scalars(select(VlanChange).where(VlanChange.asset_id == asset_id, VlanChange.status.in_(OPEN))
                      .order_by(VlanChange.id.desc())).first()


def request_change(db: Session, asset: Asset, to_vlan: int, reason: str, actor: str) -> VlanChange:
    if is_meraki_asset(asset):
        raise VlanRefused("This is Meraki network gear; its ports are store uplinks and AEGIS won't move them")
    label = label_for(asset.site_id, to_vlan)
    if label is None:
        allowed = vlan_profiles(asset.site_id)
        raise VlanRefused(f"VLAN {to_vlan} isn't a named VLAN. Pick one of: "
                          + (", ".join(f"{k} ({v})" for k, v in allowed.items()) or "none set (VLAN_PROFILES is empty)"))
    if asset.vlan_id == to_vlan:
        raise VlanRefused(f"{asset.hostname or asset.mac_address} is already on VLAN {to_vlan}")
    existing = open_change(db, asset.id)
    if existing is not None:
        if existing.status == "PENDING" and existing.to_vlan == to_vlan:
            return existing
        raise VlanRefused(f"VLAN change {existing.id} for this device is still {existing.status.lower()}; "
                          "finish or revert it first")
    ch = VlanChange(asset_id=asset.id, site_id=asset.site_id, mac_address=asset.mac_address,
                    to_vlan=to_vlan, to_label=label, from_vlan=asset.vlan_id, reason=reason,
                    requested_by=actor, status="PENDING")
    db.add(ch)
    db.flush()
    audit(db, actor, "vlan_change_requested", f"asset:{asset.id}", change_id=ch.id, to_vlan=to_vlan, reason=reason)
    return ch


def _network_for(db: Session, site_id: str) -> Optional[str]:
    return db.scalars(select(MerakiNetwork.network_id).where(MerakiNetwork.site_id == site_id)
                      .order_by(MerakiNetwork.network_id)).first()


def _locate(db: Session, ch: VlanChange, client: MerakiClient) -> tuple[str, str, Optional[str], int]:
    """(serial, port, switch name, current VLAN) for the device, or raise VlanRefused."""
    ch.network_id = _network_for(db, ch.site_id)
    if ch.network_id is None:
        raise MerakiError(f"no Meraki network known for site {ch.site_id}; run the Meraki sync")
    c = client.network_client(ch.network_id, ch.mac_address)
    if (c.get("recentDeviceConnection") or "").lower() != "wired":
        raise VlanRefused("Meraki sees this device on Wi-Fi. A wireless client's VLAN comes from the SSID "
                          "or a group policy, so change it there in the Meraki dashboard")
    serial, port = c.get("recentDeviceSerial"), c.get("switchport")
    if not serial or not port:
        raise VlanRefused("Meraki doesn't know which switch port this device is on (it may be plugged into "
                          "the MX or a non-Meraki switch). Change the VLAN on that device by hand")
    p = client.switch_port(serial, str(port))
    if (p.get("type") or "").lower() != ACCESS_PORT:
        raise VlanRefused(f"Port {port} on {c.get('recentDeviceName') or serial} is a {p.get('type')} port. "
                          "Changing it would move every device behind it")
    mac = ch.mac_address.lower()
    others = {(x.get("mac") or "").lower() for x in client.device_clients(serial)
              if str(x.get("switchport")) == str(port)} - {mac, ""}
    if others:
        raise VlanRefused(f"Port {port} also carried {len(others)} other device(s) in the last 24 hours "
                          f"({', '.join(sorted(others)[:3])}). Moving the port would move them too")
    return serial, str(port), c.get("recentDeviceName"), int(p["vlan"]) if p.get("vlan") is not None else None


def approve(db: Session, ch: VlanChange, actor: str, client: Optional[MerakiClient] = None,
            client_ip: Optional[str] = None) -> VlanChange:
    if ch.status != "PENDING":
        raise ValueError(f"VLAN change is {ch.status}, not PENDING")
    ch.decided_by, ch.decided_at = actor, datetime.now(timezone.utc)
    asset = db.get(Asset, ch.asset_id)
    if ch.site_id.startswith(DEMO_PREFIX):
        ch.status = "APPLIED"
        ch.switch_name, ch.port_id = f"ms-{ch.site_id[-3:].lower()}", "7"
        ch.result = (f"Demo site: no Meraki call made. A real store would get port {ch.port_id} on "
                     f"{ch.switch_name} set from VLAN {ch.from_vlan} to VLAN {ch.to_vlan}.")
        if asset is not None:
            asset.vlan_id = ch.to_vlan
    else:
        try:
            client = client or MerakiClient(settings.meraki_write_key, settings.meraki_base_url)
            serial, port, name, current = _locate(db, ch, client)
            ch.switch_serial, ch.port_id, ch.switch_name, ch.from_vlan = serial, port, name, current
            if current == ch.to_vlan:
                ch.status = "APPLIED"
                ch.result = f"Port {port} on {name or serial} was already on VLAN {ch.to_vlan}; nothing changed"
            else:
                answer = client.set_switch_port_vlan(serial, port, ch.to_vlan)
                ch.status = "APPLIED"
                ch.result = (f"Meraki set port {port} on {name or serial} from VLAN {current} "
                             f"to VLAN {answer.get('vlan', ch.to_vlan)}")
            if asset is not None:
                asset.vlan_id = ch.to_vlan
        except (MerakiError, VlanRefused) as e:
            ch.status = "FAILED"
            ch.result = str(e)[:1000]
    audit(db, actor, "vlan_change_approved", f"asset:{ch.asset_id}", client_ip,
          change_id=ch.id, outcome=ch.status, result=ch.result)
    return ch


def reject(db: Session, ch: VlanChange, actor: str, client_ip: Optional[str] = None) -> VlanChange:
    if ch.status != "PENDING":
        raise ValueError(f"VLAN change is {ch.status}, not PENDING")
    ch.status, ch.decided_by, ch.decided_at = "REJECTED", actor, datetime.now(timezone.utc)
    audit(db, actor, "vlan_change_rejected", f"asset:{ch.asset_id}", client_ip, change_id=ch.id)
    return ch


def revert(db: Session, ch: VlanChange, actor: str, client: Optional[MerakiClient] = None,
           client_ip: Optional[str] = None) -> VlanChange:
    """Put the port back on the VLAN it had. A failed change just closes."""
    if ch.status not in ("APPLIED", "FAILED"):
        raise ValueError(f"VLAN change is {ch.status}; only applied or failed changes can be reverted")
    asset = db.get(Asset, ch.asset_id)
    if ch.status == "APPLIED" and ch.from_vlan is not None:
        if not ch.site_id.startswith(DEMO_PREFIX) and ch.switch_serial and ch.port_id:
            client = client or MerakiClient(settings.meraki_write_key, settings.meraki_base_url)
            try:
                now_vlan = client.switch_port(ch.switch_serial, ch.port_id).get("vlan")
                if now_vlan is not None and int(now_vlan) != ch.to_vlan:
                    raise ValueError(f"Port {ch.port_id} is on VLAN {now_vlan} now, not {ch.to_vlan}; someone "
                                     "changed it since. Not touching it")
                client.set_switch_port_vlan(ch.switch_serial, ch.port_id, ch.from_vlan)
            except MerakiError as e:
                audit(db, actor, "vlan_change_revert_failed", f"asset:{ch.asset_id}", client_ip,
                      change_id=ch.id, error=str(e)[:300])
                raise
        if asset is not None:
            asset.vlan_id = ch.from_vlan
    was_applied = ch.status == "APPLIED"
    ch.status = "REVERTED"
    ch.result = (ch.result or "") + (f" | put back on VLAN {ch.from_vlan} by {actor}" if was_applied
                                     else f" | closed by {actor}; nothing had changed")
    audit(db, actor, "vlan_change_reverted", f"asset:{ch.asset_id}", client_ip, change_id=ch.id)
    return ch
