"""Demo data so a fresh install shows something before the first real scan.

Every advisory ID starts with DEMO- and every site ID with DEMO-, so nothing here
can be mistaken for a real CVE or a real store. The findings and alerts are built
by the same match_asset / record_findings / rebuild_alerts code the nightly cycle
runs, so the demo exercises the real pipeline rather than hand-written rows.

  python -m app.manage seed-demo     (adds the demo rows)
  python -m app.manage clear-demo    (removes them again)
"""
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.database import (Advisory, ApprovalStatus, Asset, AssetRole, CveIntel, FleetAlert,
                          Finding)
from app.pipeline import match_asset, rebuild_alerts, record_findings

DEMO_PREFIX = "DEMO-"
SITES = ["DEMO-HO", "DEMO-STORE-001", "DEMO-STORE-002", "DEMO-STORE-003"]

# (advisory id, source package, fixed version or None, Ubuntu priority, summary)
ADVISORIES = [
    ("DEMO-2026-0001", "openssl", "3.0.2-0ubuntu1.20", "high",
     "TLS handshake memory corruption in libssl"),
    ("DEMO-2026-0002", "sudo", "1.9.9-1ubuntu2.6", "medium",
     "Privilege escalation through a crafted sudoers alias"),
    ("DEMO-2026-0003", "openssh", "1:8.9p1-3ubuntu0.14", "high",
     "Pre-auth race condition in sshd signal handling"),
    ("DEMO-2026-0004", "glibc", None, "low",
     "Unfixed low-priority issue (recorded, not alerted)"),
    ("DEMO-2026-0005", "glibc", None, "critical",
     "Unfixed critical issue in the dynamic loader (alerts even without a fix)"),
]
# Pretend intel: 0001 is in KEV with a high EPSS, 0003 has a moderate EPSS
INTEL = {"DEMO-2026-0001": (True, 0.94), "DEMO-2026-0003": (False, 0.31)}

OLD = {"openssl": "3.0.2-0ubuntu1.15", "sudo": "1.9.9-1ubuntu2.4",
       "openssh": "1:8.9p1-3ubuntu0.10", "glibc": "2.35-0ubuntu3.8"}
PATCHED = {"openssl": "3.0.2-0ubuntu1.20", "sudo": "1.9.9-1ubuntu2.6",
           "openssh": "1:8.9p1-3ubuntu0.14", "glibc": "2.35-0ubuntu3.8"}


# Real vendor prefixes (OUIs) so the approval queue shows real vendor names;
# the last 3 bytes are made up
OUI = {AssetRole.HEAD_OFFICE_SERVER: "F8:BC:12", AssetRole.POS_BOH: "B8:CA:3A", AssetRole.PRINTER: "00:07:4D"}

# One device a store would actually need to decide on, per site
PENDING = [
    dict(mac="8C:85:90:4A:12:01", hostname="Stockroom-iPad", vlan_id=40,
         dhcp_fingerprint="1,121,3,6,15,114,119,252", mdns_services=["_companion-link._tcp.local"]),
    dict(mac="A4:60:11:2B:07:02", hostname="VX820-LANE3", vlan_id=20, dhcp_fingerprint="1,3,6,15,28,42"),
    dict(mac="B8:27:EB:5C:33:03", hostname="signage-front-window", vlan_id=40,
         dhcp_fingerprint="1,3,6,12,15,28,42", mdns_services=["_googlecast._tcp.local"]),
]


def _asset(site, n, role, status, ip, mac=None, **kw) -> Asset:
    mac = mac or f"{OUI[role]}:{SITES.index(site):02X}:00:{n:02X}"
    return Asset(site_id=site, mac_address=mac, ip_address=ip, role=role, status=status, **kw)


def seed(db: Session) -> dict:
    if db.scalars(select(Asset).where(Asset.site_id.like(f"{DEMO_PREFIX}%"))).first():
        return {"skipped": "demo data already present"}

    for adv_id, pkg, fixed, prio, summary in ADVISORIES:
        db.add(Advisory(source="osv", advisory_id=adv_id, cve_ids=[adv_id], ecosystem="Ubuntu:22.04:LTS",
                        package=pkg, scheme="deb", introduced="0", fixed=fixed,
                        distro_priority=prio, summary=summary))
    for cve, (kev, epss) in INTEL.items():
        db.add(CveIntel(cve_id=cve, in_kev=kev, epss=epss))

    ubuntu = dict(os_release="ubuntu-22.04", package_scheme="deb", auth_scan_eligible=True)
    assets = [
        _asset("DEMO-HO", 1, AssetRole.HEAD_OFFICE_SERVER, ApprovalStatus.APPROVED, "10.0.1.10",
               hostname="ho-app-01", vlan_id=10, criticality=15, internet_exposed=True, source_packages=OLD, **ubuntu),
        _asset("DEMO-HO", 2, AssetRole.HEAD_OFFICE_SERVER, ApprovalStatus.APPROVED, "10.0.1.11",
               hostname="ho-app-02", vlan_id=10, criticality=12, source_packages=PATCHED, **ubuntu),
    ]
    for i, site in enumerate(SITES[1:], start=1):
        packages = OLD if i != 3 else PATCHED
        assets += [
            _asset(site, 1, AssetRole.POS_BOH, ApprovalStatus.APPROVED, f"10.{i}.20.5",
                   hostname=f"boh-{i:03d}", vlan_id=20, criticality=13, source_packages=packages, **ubuntu),
            _asset(site, 2, AssetRole.PRINTER, ApprovalStatus.PASSIVE_ONLY, f"10.{i}.30.9",
                   hostname=f"prn-{i:03d}", vlan_id=30, criticality=3,
                   auth_exception_reason="Printer firmware can't accept read-only credentials"),
            _asset(site, 3, AssetRole.UNKNOWN, ApprovalStatus.PENDING_APPROVAL, f"10.{i}.40.{20 + i}",
                   **PENDING[i - 1]),
        ]
    db.add_all(assets)
    db.flush()

    findings = 0
    for a in assets:
        if a.status == ApprovalStatus.APPROVED and a.source_packages:
            findings += record_findings(db, a, match_asset(db, a))[0]
    alerts = rebuild_alerts(db)
    db.commit()
    return {"sites": len(SITES), "assets": len(assets), "findings": findings, "alerts": len(alerts)}


def clear(db: Session) -> dict:
    demo_assets = select(Asset.id).where(Asset.site_id.like(f"{DEMO_PREFIX}%"))
    f = db.execute(delete(Finding).where(Finding.asset_id.in_(demo_assets))).rowcount
    a = db.execute(delete(Asset).where(Asset.site_id.like(f"{DEMO_PREFIX}%"))).rowcount
    al = db.execute(delete(FleetAlert).where(FleetAlert.cve_id.like(f"{DEMO_PREFIX}%"))).rowcount
    db.execute(delete(Advisory).where(Advisory.advisory_id.like(f"{DEMO_PREFIX}%")))
    db.execute(delete(CveIntel).where(CveIntel.cve_id.like(f"{DEMO_PREFIX}%")))
    db.commit()
    return {"assets": a, "findings": f, "alerts": al}
