import ipaddress
from dataclasses import dataclass
from typing import Iterable, Optional
from app.database import ApprovalStatus, AssetRole

# Known mobile/laptop DHCP Option 55 fingerprints (iOS, Android, macOS, Windows 11)
MOBILE_LAPTOP_DHCP_FINGERPRINTS = {
    "1,121,3,6,15,114,119,252",       # iOS / macOS
    "1,3,6,15,26,28,51,58,59,43",     # Android
    "1,3,6,15,31,33,43,44,46,47,119,121,249,252",  # Windows 10/11 Laptop
}

# Common Printer OUI prefixes (HP, Zebra, Epson, Ricoh, Brother, Canon)
PRINTER_OUIS = {
    "00:17:A4", "3C:D9:2B", "00:07:4D", "00:00:48",
    "00:00:74", "00:80:77", "00:1E:8F", "AC:3F:A4",
}

PRINTER_MDNS_TOKENS = ("_ipp._tcp", "_printer._tcp", "_pdl-datastream._tcp", "zebra", "epson")

AUTH_ELIGIBLE_ROLES = {
    AssetRole.HEAD_OFFICE_SERVER,
    AssetRole.STORE_ROUTER,
    AssetRole.POS_BOH,
    # Workstations accept credentials, so PCI DSS 11.3.1.2 expects an authenticated scan
    AssetRole.WORKSTATION,
}


@dataclass
class ClassificationResult:
    status: ApprovalStatus
    role: AssetRole
    auth_scan_eligible: bool
    auth_exception_reason: Optional[str]
    is_randomized_mac: bool


def is_laa_randomized_mac(mac: str) -> bool:
    """
    IEEE 802 Locally Administered Address (LAA) check.
    If the 2nd hex character of the first octet is in {2, 6, A, E}, bit 1 (0x02) is set.
    """
    cleaned = mac.strip().upper().replace("-", ":")
    if len(cleaned) < 2:
        return False
    return cleaned[1] in {"2", "6", "A", "E"}


def is_ip_excluded(ip: str, excluded_cidrs: Iterable[str]) -> bool:
    try:
        target = ipaddress.ip_address(ip)
    except ValueError:
        return True
    for entry in excluded_cidrs:
        try:
            if target in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def is_printer(mac: str, mdns_services: list[str] | None = None, snmp_sysdescr: str = "") -> bool:
    oui = mac.strip().upper().replace("-", ":")[:8]
    if oui in PRINTER_OUIS:
        return True
    if mdns_services:
        joined = " ".join(mdns_services).lower()
        if any(tok in joined for tok in PRINTER_MDNS_TOKENS):
            return True
    if any(tok in snmp_sysdescr.lower() for tok in ("printer", "laserjet", "zebra", "epson", "ricoh")):
        return True
    return False


def classify_discovered_asset(
    ip_address: str,
    mac_address: str,
    vlan_id: Optional[int],
    dhcp_fingerprint: Optional[str],
    mdns_services: Optional[list[str]],
    excluded_ips: Iterable[str],
    sensitive_vlans: Iterable[int],
) -> ClassificationResult:
    # 1. Explicit IP / VLAN Blocklist
    if is_ip_excluded(ip_address, excluded_ips) or (vlan_id is not None and vlan_id in set(sensitive_vlans)):
        return ClassificationResult(
            status=ApprovalStatus.BLOCKED_EXCLUDED,
            role=AssetRole.UNKNOWN,
            auth_scan_eligible=False,
            auth_exception_reason="Asset resides in EXCLUDED_IPS or SENSITIVE_VLANS policy blocklist.",
            is_randomized_mac=is_laa_randomized_mac(mac_address),
        )

    # 2. Permanent Printer & Legacy Safeguard
    if is_printer(mac_address, mdns_services):
        return ClassificationResult(
            status=ApprovalStatus.PASSIVE_ONLY,
            role=AssetRole.PRINTER,
            auth_scan_eligible=False,
            auth_exception_reason="PCI DSS 11.3.1.2 Exception: Network/Receipt printer; active/credentialed scanning prohibited to prevent print-spooler crashes.",
            is_randomized_mac=False,
        )

    # 3. Automated Randomized MAC (BYOD) Bypass
    randomized = is_laa_randomized_mac(mac_address)
    if randomized and dhcp_fingerprint in MOBILE_LAPTOP_DHCP_FINGERPRINTS:
        return ClassificationResult(
            status=ApprovalStatus.BYOD_PASSIVE_ONLY,
            role=AssetRole.BYOD_MOBILE,
            auth_scan_eligible=False,
            auth_exception_reason="PCI DSS 11.3.1.2 Exception: Unmanaged BYOD device (LAA randomized MAC + mobile DHCP fingerprint); out of credentialed scan scope.",
            is_randomized_mac=True,
        )

    # 4. Strict Default-Deny Gatekeeper
    return ClassificationResult(
        status=ApprovalStatus.PENDING_APPROVAL,
        role=AssetRole.UNKNOWN,
        auth_scan_eligible=False,
        auth_exception_reason="Pending admin classification and approval.",
        is_randomized_mac=randomized,
    )
