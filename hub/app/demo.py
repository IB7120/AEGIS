"""Demo data so a fresh install shows something before the first real scan.

Every site ID starts with DEMO-, so no demo store can be mistaken for a real one.
The advisories are real, public CVEs with the exact Ubuntu 22.04 fix versions from
Ubuntu's OSV feed, and the KEV and EPSS values are real (checked December 2026). Real
IDs are what let the optional AI remediation run on the demo: the privacy proxy only
sends well-formed CVE IDs out. The advisory rows themselves keep a DEMO- prefix so a
later OSV refresh never collides with them and clear-demo can find them again.

The findings and alerts are built by the same match_asset / record_findings /
rebuild_alerts code the nightly cycle runs, so the demo exercises the real pipeline.

  python -m app.manage seed-demo     (adds the demo rows)
  python -m app.manage clear-demo    (removes them again)
"""
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.database import (Advisory, ApprovalStatus, Asset, AssetRole, CveIntel, FleetAlert,
                          Finding, MerakiNetwork, QuarantineRequest, VlanChange)
from app.meraki.service import MERAKI_OS_PREFIX, firmware_cpe, propose_for_kev
from app.overwatch import demo as overwatch_demo
from app.pipeline import match_asset, rebuild_alerts, record_findings

DEMO_PREFIX = "DEMO-"
SITES = ["DEMO-HO", "DEMO-STORE-001", "DEMO-STORE-002", "DEMO-STORE-003"]

# (CVE, source package, Ubuntu 22.04 fixed version or None, Ubuntu priority, summary)
# Fixed versions and priorities: https://api.osv.dev/v1/vulns/UBUNTU-<CVE>
ADVISORIES = [
    ("CVE-2023-4911", "glibc", "2.35-0ubuntu3.4", "high",
     "Looney Tunables: buffer overflow in the dynamic loader's GLIBC_TUNABLES handling "
     "lets a local user run code as root through setuid programs"),
    ("CVE-2023-22809", "sudo", "1.9.9-1ubuntu2.2", "medium",
     "sudoedit trusts extra arguments in the user's EDITOR variables, letting a user "
     "allowed to edit one file edit any file as root"),
    ("CVE-2024-6387", "openssh", "1:8.9p1-3ubuntu0.10", "high",
     "regreSSHion: signal handler race in sshd can let an unauthenticated remote "
     "attacker run code as root on glibc-based Linux"),
    ("CVE-2016-20013", "glibc", None, "negligible",
     "sha256crypt and sha512crypt take time proportional to password length, so very "
     "long passwords can tie up the CPU (no fix planned: recorded, not alerted)"),
    ("CVE-2023-0286", "openssl", "3.0.2-0ubuntu1.8", "high",
     "Type confusion when comparing X.400 addresses in X.509 GeneralNames can let an "
     "attacker read memory or crash the process during CRL checks"),
]
# Real CISA KEV membership and FIRST EPSS scores (2026-12-15)
INTEL = {"CVE-2023-4911": (True, 0.638), "CVE-2024-6387": (False, 0.995),
         "CVE-2023-0286": (False, 0.599), "CVE-2023-22809": (False, 0.554)}

# Meraki firmware. The CVEs are real Cisco advisories for the AnyConnect VPN server on
# Meraki MX (published 2 October 2024, CVSS from Cisco's CVE records). The version range
# below is a DEMO range, not Cisco's: a live install gets the real ranges from NVD for
# cpe:2.3:o:cisco:meraki_mx_firmware during the nightly intel refresh.
MERAKI_ADVISORIES = [
    ("CVE-2024-20498", 8.6, "AnyConnect VPN server on Meraki MX: crafted traffic can make an "
     "unauthenticated remote attacker restart the VPN service and drop every VPN user"),
    ("CVE-2024-20509", 5.8, "AnyConnect VPN server on Meraki MX: an unauthenticated remote attacker "
     "can hijack a user's VPN session or cut individual users off"),
]
MERAKI_DEMO_RANGE = ("16.2", "18.211.4")     # introduced, fixed: illustrative only
# (productType, model, firmware string as the Dashboard API returns it, name suffix)
MERAKI_GEAR = [
    ("appliance", "MX67", "MX 18.107.2", "mx"),
    ("switch", "MS120-8LP", "switch-16-4", "ms"),
    ("wireless", "MR36", "wireless-29-5-1", "mr"),
]
MERAKI_OUI = "9C:E3:30"   # Cisco Meraki
# Cameras. CVE-2021-36260 is real: unauthenticated command injection in the web server of
# many Hikvision cameras (CVSS 9.8, on CISA's KEV list since January 2022, EPSS 0.998). The
# model and version range are a DEMO range, not Hikvision's full list.
CAMERA_CVE = ("CVE-2021-36260", 9.8, "Hikvision camera web server: an unauthenticated attacker on the "
              "network can send a crafted message and run commands as root on the camera")
CAMERA_PRODUCT = "hikvision:ds-2cd2143g0-i_firmware"
CAMERA_DEMO_RANGE = ("0", "5.5.800")
HIKVISION_OUI, DAHUA_OUI, AXIS_OUI = "0C:75:D2", "74:C9:29", "B8:A4:4F"
DEMO_CVES = [a[0] for a in ADVISORIES] + [a[0] for a in MERAKI_ADVISORIES] + [CAMERA_CVE[0]]

# Real jammy versions: an unpatched 2022 install, and one with every fix above
OLD = {"openssl": "3.0.2-0ubuntu1.7", "sudo": "1.9.9-1ubuntu2.1",
       "openssh": "1:8.9p1-3ubuntu0.1", "glibc": "2.35-0ubuntu3.1"}
PATCHED = {"openssl": "3.0.2-0ubuntu1.17", "sudo": "1.9.9-1ubuntu2.5",
           "openssh": "1:8.9p1-3ubuntu0.10", "glibc": "2.35-0ubuntu3.19"}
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


def seed_cameras(db: Session) -> dict:
    """Cameras for the demo stores: Meraki MV and third-party, one dark, one on the till VLAN,
    one with an exploited web-server bug. Safe to run on an install seeded before cameras."""
    if db.scalars(select(Asset).where(Asset.site_id.like(f"{DEMO_PREFIX}%"),
                                      Asset.mac_address.like(f"{HIKVISION_OUI}%"))).first():
        return {"skipped": "demo cameras already present"}
    now = datetime.now(timezone.utc)
    if db.scalars(select(Advisory).where(Advisory.advisory_id == f"{DEMO_PREFIX}CAM-{CAMERA_CVE[0]}")).first() is None:
        db.add(Advisory(source="nvd", advisory_id=f"{DEMO_PREFIX}CAM-{CAMERA_CVE[0]}", cve_ids=[CAMERA_CVE[0]],
                        ecosystem="cpe", package=CAMERA_PRODUCT, scheme="generic",
                        introduced=CAMERA_DEMO_RANGE[0], fixed=CAMERA_DEMO_RANGE[1],
                        cvss_score=CAMERA_CVE[1], summary=CAMERA_CVE[2]))
    if db.get(CveIntel, CAMERA_CVE[0]) is None:
        db.add(CveIntel(cve_id=CAMERA_CVE[0], in_kev=True, epss=0.998, kev_date_added="2022-01-10"))
    cams = []
    for i, site in enumerate(SITES[1:], start=1):
        # Meraki MV: firmware and online/offline come from the Dashboard API
        fw = "camera-5-2"
        cams.append(Asset(site_id=site, mac_address=f"{MERAKI_OUI}:{i:02X}:50:01", ip_address=f"10.{i}.50.2",
                          hostname=f"mv-{i:03d}-entrance", os_family=f"{MERAKI_OS_PREFIX} MV13", os_release=fw,
                          role=AssetRole.CAMERA, status=ApprovalStatus.APPROVED, criticality=6, vlan_id=50,
                          cpes=[firmware_cpe("camera", fw)], device_status="offline" if i == 2 else "online",
                          device_status_at=now, last_seen=now, first_seen=now - timedelta(days=200)))
        # Third-party cameras found by the store agent
        old_fw = i == 1
        hik_cpe = f"cpe:2.3:o:{CAMERA_PRODUCT}:{'5.5.0' if old_fw else '5.7.3'}:*:*:*:*:*:*:*"
        cams.append(Asset(site_id=site, mac_address=f"{HIKVISION_OUI}:{i:02X}:50:02",
                          ip_address=f"10.{i}.20.40" if i == 1 else f"10.{i}.50.3",
                          hostname=f"cam-{i:03d}-stockroom", role=AssetRole.CAMERA, status=ApprovalStatus.APPROVED,
                          criticality=6, vlan_id=20 if i == 1 else 50, cpes=[hik_cpe], banner_cpes=[hik_cpe],
                          os_release=f"V{'5.5.0' if old_fw else '5.7.3'}",
                          last_seen=now - timedelta(hours=3) if i == 3 else now, first_seen=now - timedelta(days=120)))
        cams.append(Asset(site_id=site, mac_address=f"{AXIS_OUI}:{i:02X}:50:03", ip_address=f"10.{i}.50.4",
                          hostname=f"axis-{i:03d}-registers", role=AssetRole.CAMERA, status=ApprovalStatus.APPROVED,
                          criticality=6, vlan_id=50, last_seen=now, first_seen=now - timedelta(days=90)))
    # A camera somebody plugged into the staff VLAN without asking
    cams.append(Asset(site_id="DEMO-STORE-002", mac_address=f"{DAHUA_OUI}:02:50:09", ip_address="10.2.40.77",
                      hostname="IPC-HDW2431", vlan_id=40, status=ApprovalStatus.PENDING_APPROVAL,
                      role=AssetRole.UNKNOWN, last_seen=now, first_seen=now - timedelta(hours=5)))
    db.add_all(cams)
    db.flush()
    findings = sum(record_findings(db, a, match_asset(db, a))[0]
                   for a in cams if a.status == ApprovalStatus.APPROVED and a.cpes)
    rebuild_alerts(db)
    db.commit()
    return {"cameras": len(cams), "findings": findings}


def seed(db: Session) -> dict:
    if db.scalars(select(Asset).where(Asset.site_id.like(f"{DEMO_PREFIX}%"))).first():
        # An install seeded before overwatch or cameras existed still gets those rows
        added = {"overwatch": overwatch_demo.seed(db), "cameras": seed_cameras(db)}
        added = {k: v for k, v in added.items() if "skipped" not in v}
        return {"skipped": "demo data already present", **added}

    for cve, pkg, fixed, prio, summary in ADVISORIES:
        db.add(Advisory(source="osv", advisory_id=f"{DEMO_PREFIX}UBUNTU-{cve}", cve_ids=[cve],
                        ecosystem="Ubuntu:22.04:LTS", package=pkg, scheme="deb", introduced="0",
                        fixed=fixed, distro_priority=prio, summary=summary))
    for cve, (kev, epss) in INTEL.items():
        if db.get(CveIntel, cve) is None:      # a real KEV/EPSS refresh may already have it
            db.add(CveIntel(cve_id=cve, in_kev=kev, epss=epss,
                            kev_date_added="2023-11-21" if kev else None))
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
    for cve, cvss, summary in MERAKI_ADVISORIES:
        db.add(Advisory(source="nvd", advisory_id=f"{DEMO_PREFIX}MERAKI-{cve}", cve_ids=[cve],
                        ecosystem="cpe", package="cisco:meraki_mx_firmware", scheme="generic",
                        introduced=MERAKI_DEMO_RANGE[0], fixed=MERAKI_DEMO_RANGE[1],
                        cvss_score=cvss, summary=summary))
    for i, site in enumerate(SITES[1:], start=1):
        db.merge(MerakiNetwork(network_id=f"{DEMO_PREFIX}N_{i:03d}", org_id=f"{DEMO_PREFIX}ORG",
                               name=site, site_id=site))
        for n, (ptype, model, fw, short) in enumerate(MERAKI_GEAR, start=1):
            if ptype == "appliance" and i == 3:
                fw = "MX 19.1.4"          # the patched store
            cpe = firmware_cpe(ptype, fw)
            assets.append(Asset(site_id=site, mac_address=f"{MERAKI_OUI}:{i:02X}:10:{n:02X}",
                                ip_address=f"10.{i}.1.{n}", hostname=f"{short}-{i:03d}",
                                os_family=f"{MERAKI_OS_PREFIX} {model}", os_release=fw,
                                role=AssetRole.STORE_ROUTER, status=ApprovalStatus.APPROVED,
                                criticality=12 if ptype == "appliance" else 8, vlan_id=1,
                                internet_exposed=ptype == "appliance", cpes=[cpe]))
    db.add_all(assets)
    db.flush()

    findings = 0
    for a in assets:
        if a.status == ApprovalStatus.APPROVED and (a.source_packages or a.cpes):
            findings += record_findings(db, a, match_asset(db, a))[0]
    alerts = rebuild_alerts(db)
    proposed = propose_for_kev(db)
    db.commit()
    overwatch = overwatch_demo.seed(db)
    cams = seed_cameras(db)
    return {"sites": len(SITES), "assets": len(assets), "findings": findings, "alerts": len(alerts),
            "quarantine_proposed": proposed, "overwatch": overwatch, "cameras": cams}


def clear(db: Session) -> dict:
    overwatch_demo.clear(db)
    demo_assets = select(Asset.id).where(Asset.site_id.like(f"{DEMO_PREFIX}%"))
    f = db.execute(delete(Finding).where(Finding.asset_id.in_(demo_assets))).rowcount
    db.execute(delete(QuarantineRequest).where(QuarantineRequest.site_id.like(f"{DEMO_PREFIX}%")))
    db.execute(delete(VlanChange).where(VlanChange.site_id.like(f"{DEMO_PREFIX}%")))
    db.execute(delete(MerakiNetwork).where(MerakiNetwork.site_id.like(f"{DEMO_PREFIX}%")))
    a = db.execute(delete(Asset).where(Asset.site_id.like(f"{DEMO_PREFIX}%"))).rowcount
    # The CVEs are real, so only drop alerts that cover nothing but demo sites
    al = 0
    for alert in db.scalars(select(FleetAlert).where(FleetAlert.cve_id.in_(DEMO_CVES))).all():
        if all(str(s).startswith(DEMO_PREFIX) for s in alert.affected_site_ids or []):
            db.delete(alert)
            al += 1
    db.execute(delete(Advisory).where(Advisory.advisory_id.like(f"{DEMO_PREFIX}%")))
    # KEV/EPSS rows are real public facts and may be shared with real findings: kept
    db.commit()
    return {"assets": a, "findings": f, "alerts": al}
