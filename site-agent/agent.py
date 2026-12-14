import os
import time
import logging
import requests
from scapy.all import sniff, ARP, DHCP, Ether, UDP, DNS, DNSRR, Dot1Q

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("site-agent")

SITE_ID = os.getenv("SITE_ID", "STORE-001")
HUB_URL = os.getenv("HUB_API_URL", "https://hub.internal.retail.local:8443")
AGENT_TOKEN = os.getenv("AGENT_API_TOKEN", "")
INTERFACE = os.getenv("CAPTURE_INTERFACE", "eth0")
CA_BUNDLE = os.getenv("HUB_CA_BUNDLE", True)

# Local dedup cache to avoid flooding the Hub API
SEEN_CACHE: dict[str, float] = {}
REPORT_INTERVAL_SEC = 300


def parse_dhcp_options(dhcp_layer) -> tuple[str | None, str | None]:
    hostname = None
    param_req_list = None
    for opt in dhcp_layer.options:
        if isinstance(opt, tuple):
            key, val = opt[0], opt[1]
            if key == "hostname":
                hostname = val.decode("utf-8", errors="ignore") if isinstance(val, bytes) else str(val)
            elif key == "param_req_list":
                param_req_list = ",".join(str(x) for x in val)
    return hostname, param_req_list


def report_observation(payload: dict) -> None:
    mac = payload.get("mac_address")
    now = time.time()
    if mac in SEEN_CACHE and (now - SEEN_CACHE[mac]) < REPORT_INTERVAL_SEC:
        return
    SEEN_CACHE[mac] = now
    try:
        resp = requests.post(
            f"{HUB_URL}/api/v1/ingest/passive",
            json=payload,
            headers={"Authorization": f"Bearer {AGENT_TOKEN}"},
            verify=CA_BUNDLE,
            timeout=5,
        )
        resp.raise_for_status()
    except Exception as exc:
        logger.warning("Failed to report passive observation for %s: %s", mac, exc)


def handle_packet(pkt) -> None:
    if not pkt.haslayer(Ether):
        return

    src_mac = pkt[Ether].src.upper()
    vlan_id = int(pkt[Dot1Q].vlan) if pkt.haslayer(Dot1Q) else None

    # 1. Passive ARP
    if pkt.haslayer(ARP) and pkt[ARP].op in (1, 2):
        ip = pkt[ARP].psrc
        if ip and ip != "0.0.0.0":
            report_observation({
                "site_id": SITE_ID,
                "mac_address": src_mac,
                "ip_address": ip,
                "vlan_id": vlan_id,
                "source": "ARP",
            })

    # 2. Passive DHCP (Option 55 OS fingerprint + Hostname)
    elif pkt.haslayer(DHCP):
        hostname, fp = parse_dhcp_options(pkt[DHCP])
        report_observation({
            "site_id": SITE_ID,
            "mac_address": src_mac,
            "ip_address": pkt[0][1].src if hasattr(pkt[0][1], "src") else "0.0.0.0",
            "hostname": hostname,
            "dhcp_fingerprint": fp,
            "vlan_id": vlan_id,
            "source": "DHCP",
        })

    # 3. Passive mDNS (Printer / Service discovery)
    elif pkt.haslayer(UDP) and pkt[UDP].dport == 5353 and pkt.haslayer(DNS):
        mdns_services = []
        if pkt[DNS].an:
            for i in range(pkt[DNS].ancount):
                rr = pkt[DNS].an[i]
                if isinstance(rr, DNSRR) and rr.rrname:
                    mdns_services.append(rr.rrname.decode("utf-8", errors="ignore"))
        if mdns_services:
            report_observation({
                "site_id": SITE_ID,
                "mac_address": src_mac,
                "ip_address": pkt[1].src,
                "mdns_services": mdns_services,
                "vlan_id": vlan_id,
                "source": "MDNS",
            })


if __name__ == "__main__":
    logger.info("Starting Layer 1 passive listener on %s for site %s", INTERFACE, SITE_ID)
    sniff(
        iface=INTERFACE,
        filter="arp or (udp and (port 67 or port 68 or port 5353 or port 137))",
        prn=handle_packet,
        store=False,
    )
