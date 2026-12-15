"""Read-only SNMPv3 checks for store routers & firewalls.

The hub sends GET requests for a fixed list of OIDs (no WALK, no SET) with an
authPriv SNMPv3 user from Vault, then turns the reported OS version into a CPE 2.3
string. The CPE goes through the same NVD matching as Nmap's service CPEs.

Vault: secret/cyber-consultant/store-routers/snmpv3-readonly with fields
username, auth_key, priv_key, and optionally auth_protocol (SHA256, SHA512, SHA)
and priv_protocol (AES128, AES256). Give the user a read-only view on the device.
"""
import asyncio
import re
from dataclasses import dataclass, field
from typing import Optional

# Fixed GET list. Vendor OIDs return noSuchObject on other vendors, which is fine.
SYS_DESCR = "1.3.6.1.2.1.1.1.0"
SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
FORTINET_VERSION = "1.3.6.1.4.1.12356.101.4.1.1.0"   # fgSysVersion, e.g. "v7.2.8,build1639,240313 (GA.M)"
MIKROTIK_VERSION = "1.3.6.1.4.1.14988.1.1.4.4.0"     # mtxrLicVersion, e.g. "7.14.2"
ALLOWED_OIDS = (SYS_DESCR, SYS_OBJECT_ID, FORTINET_VERSION, MIKROTIK_VERSION)


@dataclass
class RouterInventory:
    cpes: list[str] = field(default_factory=list)
    description: str = ""
    raw: dict = field(default_factory=dict)


def _cpe(vendor: str, product: str, version: str, update: str = "*") -> str:
    # NVD escapes parentheses in Cisco IOS versions: 15.7\(3\)m8
    version = version.lower().replace("(", "\\(").replace(")", "\\)")
    return f"cpe:2.3:o:{vendor}:{product}:{version}:{update.lower()}:*:*:*:*:*:*"


def _strip_zeros(version: str) -> str:
    """17.03.04a -> 17.3.4a, the form NVD uses."""
    return re.sub(r"(?<![\w])0+(\d)", r"\1", version)


def cpes_from_snmp(values: dict) -> list[str]:
    """CPE 2.3 strings for the OS versions found in the SNMP answers."""
    descr = values.get(SYS_DESCR) or ""
    out: list[str] = []
    # IOS XE 16+ reports itself as "Cisco IOS Software [Cupertino] ... Version 17.9.4a";
    # classic IOS stops at 15.x, so the major version tells them apart
    m = re.search(r"Cisco IOS Software.*?Version\s+([0-9][\w.()]*)", descr, re.S) or \
        re.search(r"Cisco IOS[ -]XE Software.*?Version\s+([0-9][\w.()]*)", descr, re.S)
    if m:
        version = _strip_zeros(m.group(1).rstrip(","))
        major = int(re.match(r"\d+", version).group())
        out.append(_cpe("cisco", "ios_xe" if major >= 16 else "ios", version))
    m = re.search(r"JUNOS\s+(\d+\.\d+)([RSXDF][\w-]*)?", descr)
    if m:
        # NVD names 21.4R3-S5.4 as version 21.4, update r3-s5 (the .4 build suffix is dropped)
        out.append(_cpe("juniper", "junos", m.group(1), m.group(2) or "*"))
    fv = values.get(FORTINET_VERSION) or ""
    m = re.match(r"v?(\d+\.\d+\.\d+)", fv)
    if m:
        out.append(_cpe("fortinet", "fortios", m.group(1)))
    mv = values.get(MIKROTIK_VERSION) or ""
    if re.fullmatch(r"\d+(\.\d+)+", mv.strip()):
        out.append(_cpe("mikrotik", "routeros", mv.strip()))
    return out


def _protocols(creds: dict):
    from pysnmp.hlapi.v3arch.asyncio import (usmAesCfb128Protocol, usmAesCfb256Protocol,
                                             usmHMAC192SHA256AuthProtocol, usmHMAC384SHA512AuthProtocol,
                                             usmHMACSHAAuthProtocol)
    auth = {"SHA256": usmHMAC192SHA256AuthProtocol, "SHA512": usmHMAC384SHA512AuthProtocol,
            "SHA": usmHMACSHAAuthProtocol}[str(creds.get("auth_protocol", "SHA256")).upper()]
    priv = {"AES128": usmAesCfb128Protocol, "AES": usmAesCfb128Protocol,
            "AES256": usmAesCfb256Protocol}[str(creds.get("priv_protocol", "AES128")).upper()]
    return auth, priv


async def _snmp_get(host: str, creds: dict, timeout: float = 3.0) -> dict:
    from pysnmp.hlapi.v3arch.asyncio import (ContextData, ObjectIdentity, ObjectType, SnmpEngine,
                                             UdpTransportTarget, UsmUserData, get_cmd)
    auth, priv = _protocols(creds)
    # authPriv only: noAuthNoPriv or authNoPriv would send the device's details in clear text
    user = UsmUserData(creds["username"], authKey=creds["auth_key"], privKey=creds["priv_key"],
                       authProtocol=auth, privProtocol=priv)
    engine = SnmpEngine()
    try:
        target = await UdpTransportTarget.create((host, 161), timeout=timeout, retries=1)
        values = {}
        for oid in ALLOWED_OIDS:
            err_ind, err_status, _, var_binds = await get_cmd(
                engine, user, target, ContextData(), ObjectType(ObjectIdentity(oid)))
            if err_ind:
                raise RuntimeError(f"SNMPv3 GET failed: {err_ind}")
            if err_status:
                continue
            for name, val in var_binds:
                text = val.prettyPrint()
                if "No Such" not in text:
                    values[str(name)] = text
        return values
    finally:
        engine.close_dispatcher()


def collect_router_inventory(asset, vault) -> RouterInventory:
    from app.scanner.auth_readonly import ROLE_TO_ZONE
    creds = vault.get_readonly_credential(zone=ROLE_TO_ZONE[asset.role], protocol="snmpv3")
    values = asyncio.run(_snmp_get(asset.ip_address, creds))
    if SYS_DESCR not in values:
        raise RuntimeError("SNMPv3 answered without sysDescr; check the user's read view")
    cpes = cpes_from_snmp(values)
    if not cpes:
        # Without this the router looked scanned & clean while nothing was matched
        raise ValueError(f"Router OS not recognised from SNMP: {values[SYS_DESCR][:120]!r}")
    return RouterInventory(cpes=cpes, description=values[SYS_DESCR][:255], raw=values)
