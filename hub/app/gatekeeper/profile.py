"""What an admin needs to judge a pending device: who made it and what it probably is.

Passive data only: the MAC's OUI (IEEE registry in data/oui.txt), the DHCP option 55
fingerprint, mDNS service names and the hostname the device announced. These are hints
for the approval queue. The gatekeeper still decides nothing from them except the
existing printer & BYOD rules in classifier.py.
"""
import re
from functools import lru_cache
from pathlib import Path
from typing import Optional

from app.gatekeeper.classifier import MOBILE_LAPTOP_DHCP_FINGERPRINTS, is_laa_randomized_mac, is_printer

OUI_FILE = Path(__file__).parent / "data" / "oui.txt"
WINDOWS_DHCP = "1,3,6,15,31,33,43,44,46,47,119,121,249,252"
APPLE_DHCP = "1,121,3,6,15,114,119,252"
ANDROID_DHCP = "1,3,6,15,26,28,51,58,59,43"

# (pattern on the vendor name, device class); first match wins
VENDOR_CLASSES = [
    (r"verifone|ingenico|pax technology", "Payment terminal"),
    # Before "Network device": Hikvision and Dahua also make switches and NVRs, but a store
    # device with their prefix is almost always a camera or recorder
    (r"hikvision|ezviz|dahua|axis communications|hanwha|samsung techwin|vivotek|uniview|"
     r"avigilon|mobotix|reolink|amcrest|lorex|swann|bosch security|pelco|milesight", "IP camera"),
    (r"zebra|epson|brother|ricoh|canon|lexmark|xerox|kyocera", "Printer"),
    (r"cisco|juniper|fortinet|ubiquiti|meraki|aruba|routerboard|mikrotik|netgear|tp-link|palo alto", "Network device"),
    (r"vmware|xensource|qemu|parallels|microsoft corp", "Virtual machine"),
    (r"raspberry pi", "Single-board computer (Raspberry Pi)"),
    (r"apple", "Apple device"),
    (r"dell|lenovo|intel corporate|hewlett|asustek|acer|micro-star", "PC or server"),
]


@lru_cache(maxsize=1)
def _ouis() -> dict[str, str]:
    table = {}
    for line in OUI_FILE.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#") and ":" in line:
            prefix, vendor = line.split(":", 1)
            table[prefix.strip().upper()] = vendor.strip()
    return table


def vendor_for(mac: str) -> Optional[str]:
    if is_laa_randomized_mac(mac):
        return "Randomized MAC (private address)"
    prefix = re.sub(r"[^0-9A-Fa-f]", "", mac)[:6].upper()
    return _ouis().get(prefix)


def device_class(mac: str, vendor: Optional[str], dhcp_fingerprint: Optional[str],
                 mdns_services: Optional[list[str]], hostname: Optional[str]) -> str:
    services = " ".join(mdns_services or []).lower()
    if is_printer(mac, mdns_services):
        return "Printer"
    if dhcp_fingerprint in MOBILE_LAPTOP_DHCP_FINGERPRINTS and is_laa_randomized_mac(mac):
        return "Phone or laptop (BYOD)"
    for pattern, label in VENDOR_CLASSES:
        if vendor and re.search(pattern, vendor, re.I):
            if label == "Apple device" and "_companion-link" in services:
                return "Apple iPhone or iPad"
            if label == "PC or server" and dhcp_fingerprint == WINDOWS_DHCP:
                return "Windows PC"
            return label
    if "_googlecast" in services or "_airplay" in services:
        return "Media or signage player"
    if dhcp_fingerprint == WINDOWS_DHCP:
        return "Windows PC"
    if dhcp_fingerprint in (APPLE_DHCP, ANDROID_DHCP):
        return "Phone or tablet"
    if hostname and re.search(r"pos|till|lane|register", hostname, re.I):
        return "POS device (from hostname)"
    return "Unknown"


def profile(asset) -> dict:
    vendor = vendor_for(asset.mac_address or "")
    return {
        "vendor": vendor,
        "device_class": device_class(asset.mac_address or "", vendor, asset.dhcp_fingerprint,
                                     asset.mdns_services, asset.hostname),
    }
