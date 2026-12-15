"""Credentialed collectors against odd output, cut-off reads & partial failures."""
import pytest

from app import pipeline
from app.database import ApprovalStatus, Asset, AssetRole, Finding, FindingStatus
from app.scanner import auth_readonly as ar
from app.scanner import snmp_readonly
from app.scanner.auth_readonly import LinuxInventory, inventory_from_outputs, parse_windows_inventory
from sqlalchemy import select
from test_pipeline import _load_feeds, _server

UBUNTU = 'NAME="Ubuntu"\nVERSION_ID="22.04"\nID=ubuntu\n'
DPKG = "libssl3=3.0.2-0ubuntu1.12=openssl=3.0.2-0ubuntu1.12\nbash=5.1-6ubuntu1==\n"


def test_debian_inventory_from_good_output():
    inv = inventory_from_outputs((0, UBUNTU), (0, DPKG), None)
    assert inv.os_release == "ubuntu-22.04" and inv.source_packages["openssl"] == "3.0.2-0ubuntu1.12"


def test_rhel_falls_through_when_dpkg_is_missing():
    rhel = 'ID="rhel"\nVERSION_ID="9.4"\n'
    inv = inventory_from_outputs((0, rhel), (127, ""), (0, "openssl=1:3.0.7-27.el9\n"))
    assert (inv.os_release, inv.scheme, inv.packages) == ("rhel-9", "rpm", {"openssl": "1:3.0.7-27.el9"})


@pytest.mark.parametrize("os_text,dpkg,rpm,msg", [
    ((1, ""), (0, DPKG), None, "os-release"),                       # cat failed
    ((0, "PRETTY_NAME=whatever\n"), (0, DPKG), None, "os-release"),  # no ID / VERSION_ID
    ((0, UBUNTU), (0, ""), None, "listed no packages"),              # dpkg ran, printed nothing
    ((0, UBUNTU), (0, "dpkg-query: error: lock held\n"), None, "didn't parse"),
    ((0, UBUNTU), (127, ""), (127, ""), "No dpkg or rpm"),
    ((0, UBUNTU), (2, ""), (0, "garbage line\n"), "didn't parse"),
])
def test_bad_or_partial_output_raises_instead_of_returning_an_empty_host(os_text, dpkg, rpm, msg):
    with pytest.raises(ValueError, match=msg):
        inventory_from_outputs(os_text, dpkg, rpm)


class _Chan:
    def __init__(self, status):
        self.status = status

    def recv_exit_status(self):
        return self.status


class _Stream:
    def __init__(self, data, status=0):
        self.data, self.channel = data, _Chan(status)

    def read(self, n=-1):
        return self.data if n < 0 else self.data[:n]


def test_ssh_run_reports_exit_status_and_caps_output(monkeypatch):
    class Client:
        def __init__(self, out, status):
            self.out, self.status = out, status

        def exec_command(self, cmd, timeout):
            assert cmd in ar.ALLOWED_SSH_COMMANDS.values() and timeout == 30
            return None, _Stream(self.out, self.status), _Stream(b"warning\n")
    assert ar._run(Client(b"x=1=x=1\n", 0), "dpkg") == (0, "x=1=x=1\n")
    assert ar._run(Client(b"", 127), "dpkg")[0] == 127
    monkeypatch.setattr(ar, "MAX_COMMAND_OUTPUT", 10)
    with pytest.raises(RuntimeError, match="refusing to parse"):
        ar._run(Client(b"x" * 11, 0), "dpkg")


def test_cut_off_package_list_keeps_findings_open(session_factory):
    """Last night 60 packages, tonight 3 (a dropped connection): the findings must stay."""
    with session_factory() as db:
        _load_feeds(db)
        a = _server(db)
        a.installed_packages = {f"pkg{i}": "1.0" for i in range(60)}
        pipeline.evaluate_asset(db, a)
        before = {f.cve_id for f in db.scalars(select(Finding).where(Finding.status == FindingStatus.OPEN))}
        short = LinuxInventory("ubuntu-22.04", "deb", {"bash": "5.1"}, {"bash": "5.1"})
        err = pipeline.scan_asset(db, a, vault=object(), nmap_runner=lambda *_: {"open_ports": [{"port": 22}],
                                                                 "cpes": ["cpe:/a:openbsd:openssh:8.9p1"]},
                                  inventory_runner=lambda *_: short)
        assert "shrank from 60 to 1" in err
        assert len(a.installed_packages) == 60
        pipeline.evaluate_asset(db, a)
        after = {f.cve_id for f in db.scalars(select(Finding).where(Finding.status == FindingStatus.OPEN))}
        assert before and after == before


def test_small_hosts_may_shrink():
    pipeline.check_inventory_shrink(40, 5)          # under 50 packages: no guard
    pipeline.check_inventory_shrink(1400, 900)      # a real cleanup of 500 packages
    with pytest.raises(ValueError):
        pipeline.check_inventory_shrink(1400, 300)


@pytest.mark.parametrize("raw", [
    '﻿{"ProductName":"Windows 10 Pro","DisplayVersion":"22H2","CurrentBuild":"19045","UBR":7846,'
    '"InstallationType":"Client","Arch":"AMD64"}',
    'Loading personal and system profiles took 912ms.\r\n\r\n{"ProductName":"Windows 10 Pro",'
    '"DisplayVersion":"22H2","CurrentBuild":"19045","UBR":7846,"InstallationType":"Client","Arch":"AMD64"}\r\n',
])
def test_windows_output_with_bom_or_profile_banner(raw):
    inv = parse_windows_inventory(raw)
    assert inv.product == "windows 10 version 22h2 for x64-based systems" and inv.build == "19045.7846"


@pytest.mark.parametrize("raw", ["", "Access is denied.", "[1,2]", '{"CurrentBuild": "abc"}'])
def test_windows_output_that_identifies_nothing(raw):
    try:
        inv = parse_windows_inventory(raw)
    except ValueError:
        return
    assert inv.product is None or inv.build is None


def test_windows_without_ubr_reads_revision_zero():
    inv = parse_windows_inventory('{"CurrentBuild":"20348","InstallationType":"Server Core","UBR":null}')
    assert inv.product == "windows server 2022 (server core installation)" and inv.build == "20348.0"


def test_winrm_session_has_timeouts_and_validates_certificates(monkeypatch):
    seen = {}

    class FakeSession:
        def __init__(self, url, auth, **kw):
            seen.update(kw, url=url)

        def run_ps(self, script):
            assert script == ar.ALLOWED_WINRM_PS

            class R:
                status_code = 0
                std_err = b""
                std_out = b'{"ProductName":"Windows 11 Pro","DisplayVersion":"24H2","CurrentBuild":"26100",' \
                          b'"UBR":4652,"InstallationType":"Client","Arch":"AMD64"}'
            return R()

    class Vault:
        def get_readonly_credential(self, zone, protocol):
            return {"username": "svc-ro", "password": "x"}
    monkeypatch.setattr(ar.winrm, "Session", FakeSession)
    a = Asset(ip_address="10.0.2.10", role=AssetRole.WORKSTATION, status=ApprovalStatus.APPROVED)
    inv = ar.collect_windows_inventory(a, Vault())
    assert seen["url"] == "https://10.0.2.10:5986/wsman" and seen["server_cert_validation"] == "validate"
    assert seen["operation_timeout_sec"] == 20 and seen["read_timeout_sec"] == 30
    assert inv.build == "26100.4652"


def test_router_with_unrecognised_os_is_a_gap_not_clean(monkeypatch):
    async def fake_get(host, creds, timeout=3.0):
        return {snmp_readonly.SYS_DESCR: "Acme EdgeBox firmware r42"}

    class Vault:
        def get_readonly_credential(self, zone, protocol):
            return {}
    monkeypatch.setattr(snmp_readonly, "_snmp_get", fake_get)
    a = Asset(ip_address="10.0.0.1", role=AssetRole.STORE_ROUTER)
    with pytest.raises(ValueError, match="not recognised"):
        snmp_readonly.collect_router_inventory(a, Vault())


def test_router_without_sysdescr_reports_the_read_view(monkeypatch):
    async def fake_get(host, creds, timeout=3.0):
        return {}
    monkeypatch.setattr(snmp_readonly, "_snmp_get", fake_get)

    class Vault:
        def get_readonly_credential(self, zone, protocol):
            return {}
    with pytest.raises(RuntimeError, match="read view"):
        snmp_readonly.collect_router_inventory(Asset(ip_address="10.0.0.1", role=AssetRole.STORE_ROUTER), Vault())


@pytest.mark.parametrize("descr,cpe", [
    ("Cisco IOS Software [Dublin], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.12.3, RELEASE SOFTWARE (fc7)",
     "cpe:2.3:o:cisco:ios_xe:17.12.3:*:*:*:*:*:*:*"),
    ("Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.7(3)M8, RELEASE SOFTWARE (fc1)",
     "cpe:2.3:o:cisco:ios:15.7\\(3\\)m8:*:*:*:*:*:*:*"),
    ("Juniper Networks, Inc. srx345 internet router, kernel JUNOS 21.4R3-S5.4, Build date: 2023-08-01",
     "cpe:2.3:o:juniper:junos:21.4:r3-s5:*:*:*:*:*:*"),
])
def test_sysdescr_variants(descr, cpe):
    assert snmp_readonly.cpes_from_snmp({snmp_readonly.SYS_DESCR: descr}) == [cpe]
