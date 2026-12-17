"""Demo SentinelOne and NinjaOne records for the DEMO- stores, laid out so each overwatch
rule fires at least once:

  DEMO-STORE-002  ws-002-2 has no SentinelOne agent                       -> no_edr
  DEMO-STORE-003  ws-003-1 SentinelOne agent silent for 5 days            -> edr_silent
  DEMO-STORE-001  ws-001-1 NinjaOne: KB5041580 failed for 12 days         -> kev_unpatched
                  (KB5041580 fixes CVE-2024-38193 on Windows 10 22H2 per Microsoft's
                   August 2024 CVRF; CISA added that CVE to KEV on 2024-08-13)
  DEMO-STORE-001  ws-001-old still in NinjaOne, never on the network      -> not_on_network
  every store     the pending device from the main demo                  -> unmanaged

The Linux back-office boxes and head office servers all have healthy agents, so they
stay quiet.
"""
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.database import Advisory, ApprovalStatus, Asset, AssetRole, CveIntel
from app.overwatch.models import VendorDevice

PREFIX = "DEMO-"
STORES = ["DEMO-STORE-001", "DEMO-STORE-002", "DEMO-STORE-003"]
HP = "3C:52:82"   # Hewlett Packard OUI
KB, KEV_CVE = "5041580", "CVE-2024-38193"


def _ws(site: str, n: int) -> Asset:
    i = STORES.index(site) + 1
    return Asset(site_id=site, mac_address=f"{HP}:{i:02X}:10:{n:02X}", ip_address=f"10.{i}.50.{10 + n}",
                 hostname=f"ws-{i:03d}-{n}", vlan_id=50, role=AssetRole.WORKSTATION,
                 status=ApprovalStatus.APPROVED, os_family="Windows 10 22H2", criticality=8)


def seed(db: Session, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    if db.scalars(select(VendorDevice).where(VendorDevice.site_id.like(f"{PREFIX}%"))).first():
        return {"skipped": "overwatch demo data already present"}

    workstations = [_ws(s, n) for s in STORES for n in (1, 2)]
    db.add_all(workstations)
    db.flush()

    if not db.scalars(select(Advisory).where(Advisory.advisory_id == f"{PREFIX}KB{KB}/{KEV_CVE}")).first():
        db.add(Advisory(source="msrc", advisory_id=f"{PREFIX}KB{KB}/{KEV_CVE}", cve_ids=[KEV_CVE],
                        ecosystem="windows", package="Windows 10 Version 22H2 for x64-based Systems",
                        scheme="generic", introduced=None, fixed="19045.4780",
                        summary=f"Windows Ancillary Function Driver for WinSock elevation of privilege (fixed by KB{KB})"))
    if db.get(CveIntel, KEV_CVE) is None:
        db.add(CveIntel(cve_id=KEV_CVE, in_kev=True, epss=0.0, kev_date_added="2024-08-13"))

    rows: list[VendorDevice] = []
    linux = db.scalars(select(Asset).where(Asset.site_id.like(f"{PREFIX}%"),
                                           Asset.role.in_([AssetRole.POS_BOH, AssetRole.HEAD_OFFICE_SERVER]))).all()
    for a in linux:
        rows.append(VendorDevice(source="sentinelone", external_id=f"S1-{a.site_id}-{a.hostname}", site_id=a.site_id,
                                 hostname=a.hostname, mac_address=a.mac_address, last_seen=now - timedelta(minutes=7),
                                 data={"network_status": "connected", "agent_version": "24.2.2.20", "os": "linux", "infected": False}))
    for w in workstations:
        if w.hostname != "ws-002-2":
            silent = w.hostname == "ws-003-1"
            rows.append(VendorDevice(
                source="sentinelone", external_id=f"S1-{w.site_id}-{w.hostname}", site_id=w.site_id,
                hostname=w.hostname, mac_address=w.mac_address,
                last_seen=now - (timedelta(days=5) if silent else timedelta(minutes=4)),
                data={"network_status": "disconnected" if silent else "connected", "agent_version": "24.1.5.277",
                      "os": "windows", "infected": False}))
        patches = []
        if w.hostname == "ws-001-1":
            patches = [{"kb": KB, "status": "FAILED", "since": (now - timedelta(days=12)).isoformat()}]
        rows.append(VendorDevice(source="ninjaone", external_id=f"NINJA-{w.hostname}", site_id=w.site_id,
                                 hostname=w.hostname, mac_address=w.mac_address, last_seen=now - timedelta(minutes=15),
                                 data={"os": "Windows 10 Pro 22H2", "patches": patches}))
    rows.append(VendorDevice(source="ninjaone", external_id="NINJA-ws-001-old", site_id="DEMO-STORE-001",
                             hostname="ws-001-old", mac_address=f"{HP}:01:10:99", last_seen=now - timedelta(days=41),
                             data={"os": "Windows 10 Pro 21H2", "patches": []}))
    db.add_all(rows)
    db.commit()
    return {"workstations": len(workstations), "vendor_devices": len(rows)}


def clear(db: Session) -> int:
    n = db.execute(delete(VendorDevice).where(VendorDevice.site_id.like(f"{PREFIX}%"))).rowcount
    db.commit()
    return n
