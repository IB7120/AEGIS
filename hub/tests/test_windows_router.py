"""Windows patch matching (MSRC fixed builds) and read-only SNMPv3 router checks."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app import pipeline
from app.database import Advisory, ApprovalStatus, Asset, AssetRole, Finding
from app.scanner.auth_readonly import ALLOWED_WINRM_PS, parse_windows_inventory
from app.scanner.snmp_readonly import SYS_DESCR, cpes_from_snmp
from app.threat_intel import msrc

DOC = json.loads((Path(__file__).parent / "fixtures" / "msrc_2026_nov_sample.json").read_text())
@pytest.fixture()
def db(session_factory):
    with session_factory() as s:
        yield s


WIN10 = "windows 10 version 22h2 for x64-based systems"
CORE22 = "windows server 2022 (server core installation)"


def test_product_names_match_msrc_spelling():
    assert msrc.product_name({"CurrentBuild": "19045", "DisplayVersion": "22H2",
                              "InstallationType": "Client", "Arch": "AMD64"}) == WIN10
    assert msrc.product_name({"CurrentBuild": "26100", "DisplayVersion": "24H2",
                              "InstallationType": "Client", "Arch": "ARM64"}) == \
        "windows 11 version 24h2 for arm64-based systems"
    assert msrc.product_name({"CurrentBuild": "20348", "InstallationType": "Server Core"}) == CORE22
    assert msrc.product_name({"CurrentBuild": "17763", "InstallationType": "Server"}) == "windows server 2019"
    assert msrc.product_name({"CurrentBuild": "14393", "ReleaseId": "1607", "InstallationType": "Client",
                              "Arch": "x86"}) == "windows 10 version 1607 for 32-bit systems"
    assert msrc.installed_build({"CurrentBuild": "19045", "UBR": 7846}) == "19045.7846"


def test_parse_real_msrc_document():
    rows = msrc.parse_cvrf(DOC, {WIN10, CORE22})
    assert rows and {r["package"] for r in rows} == {WIN10, CORE22}
    row = next(r for r in rows if r["advisory_id"] == "KB5131096/CVE-2026-100223")
    assert row["fixed"] == "19045.7846" and row["cvss_score"] == 7.8 and row["distro_priority"] == "high"
    assert msrc.parse_cvrf(DOC, {"windows server 2012"}) == []


def _windows_asset(db, build):
    a = Asset(site_id="HO", ip_address="10.0.0.40", mac_address="00:11:22:33:44:40",
              role=AssetRole.WORKSTATION, status=ApprovalStatus.APPROVED,
              open_ports=[{"port": 5986, "service": "wsman"}])
    db.add(a)
    db.flush()
    inv = parse_windows_inventory(json.dumps({"ProductName": "Windows 10 Pro", "DisplayVersion": "22H2",
                                              "CurrentBuild": "19045", "UBR": build,
                                              "InstallationType": "Client", "Arch": "AMD64"}))
    err = pipeline.scan_asset(db, a, vault=object(), nmap_runner=lambda *_: {"open_ports": a.open_ports, "cpes": []},
                              windows_runner=lambda asset, vault: inv,
                              inventory_runner=lambda *_: (_ for _ in ()).throw(AssertionError("SSH used")))
    assert err is None
    return a


def test_windows_scan_and_match_by_build(db):
    pipeline.store_advisories(db, "msrc", Advisory.package.in_([WIN10]), msrc.parse_cvrf(DOC, {WIN10}))
    behind = _windows_asset(db, 7845)
    assert behind.os_release == "windows" and behind.installed_packages == {WIN10: "19045.7845"}
    assert pipeline.windows_products(db) == {WIN10}
    open_count, _ = pipeline.evaluate_asset(db, behind)
    assert open_count >= 1
    f = db.scalars(select(Finding).where(Finding.asset_id == behind.id)).first()
    assert f.fixed_version == "19045.7846" and f.advisory_id.startswith("KB")

    behind.installed_packages = {WIN10: "19045.7846"}   # patched to the November build
    open_count, resolved = pipeline.evaluate_asset(db, behind)
    assert open_count == 0 and resolved >= 1


def test_winrm_command_is_read_only():
    lowered = ALLOWED_WINRM_PS.lower()
    assert "get-itemproperty" in lowered and "convertto-json" in lowered
    for verb in ("set-", "remove-", "new-", "invoke-", "start-", "stop-", "restart-"):
        assert verb not in lowered


def test_router_scan_uses_snmp_and_merges_cpes(db):
    r = Asset(site_id="STORE-001", ip_address="10.1.0.1", mac_address="00:11:22:33:44:01",
              role=AssetRole.STORE_ROUTER, status=ApprovalStatus.APPROVED)
    db.add(r)
    db.flush()
    inv = SimpleNamespace(cpes=cpes_from_snmp({SYS_DESCR: "Cisco IOS Software [Cupertino], ISR Software, "
                                                           "Version 17.9.4a, RELEASE SOFTWARE (fc3)"}),
                          description="Cisco IOS XE 17.9.4a")
    err = pipeline.scan_asset(db, r, vault=object(),
                              nmap_runner=lambda *_: {"open_ports": [{"port": 22}],
                                                      "cpes": ["cpe:/a:openbsd:openssh:8.0"]},
                              router_runner=lambda asset, vault: inv)
    assert err is None
    assert "cpe:2.3:o:cisco:ios_xe:17.9.4a:*:*:*:*:*:*:*" in r.cpes
    assert any(c.startswith("cpe:2.3:a:openbsd:openssh:8.0") for c in r.cpes)


def test_snmp_parsing_for_common_vendors():
    from app.scanner.snmp_readonly import FORTINET_VERSION, MIKROTIK_VERSION
    assert cpes_from_snmp({SYS_DESCR: "Cisco IOS Software, C2900 Software, Version 15.7(3)M8, RELEASE"}) == \
        ["cpe:2.3:o:cisco:ios:15.7\\(3\\)m8:*:*:*:*:*:*:*"]
    assert cpes_from_snmp({SYS_DESCR: "Cisco IOS XE Software, Version 17.03.04a"}) == \
        ["cpe:2.3:o:cisco:ios_xe:17.3.4a:*:*:*:*:*:*:*"]
    assert cpes_from_snmp({SYS_DESCR: "Juniper Networks, Inc. srx300, kernel JUNOS 21.4R3-S5.4"}) == \
        ["cpe:2.3:o:juniper:junos:21.4:r3-s5:*:*:*:*:*:*"]
    assert cpes_from_snmp({SYS_DESCR: "FGT60F", FORTINET_VERSION: "v7.2.8,build1639,240313 (GA.M)"}) == \
        ["cpe:2.3:o:fortinet:fortios:7.2.8:*:*:*:*:*:*:*"]
    assert cpes_from_snmp({SYS_DESCR: "RouterOS RB4011", MIKROTIK_VERSION: "7.14.2"}) == \
        ["cpe:2.3:o:mikrotik:routeros:7.14.2:*:*:*:*:*:*:*"]
    assert cpes_from_snmp({SYS_DESCR: "Linux ubuntu 6.8.0"}) == []
