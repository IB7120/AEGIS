"""Step 6: the agent's packet parsing and dedup, using crafted packets (no NIC needed)."""
import agent
from scapy.all import ARP, BOOTP, DHCP, DNS, DNSRR, IP, UDP, Dot1Q, Ether

PHONE = "D2:4F:11:AA:BB:CC"


def _mac_bytes(mac):
    return bytes.fromhex(mac.replace(":", "")) + b"\x00" * 10


def test_arp_observation_with_vlan():
    pkt = Ether(src=PHONE) / Dot1Q(vlan=30) / ARP(op=1, hwsrc=PHONE, psrc="10.20.1.55")
    obs = agent.observation_from_packet(pkt)
    assert obs["ip_address"] == "10.20.1.55" and obs["vlan_id"] == 30 and obs["source"] == "ARP"


def test_dhcp_request_uses_requested_ip_and_chaddr():
    pkt = (Ether(src=PHONE) / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67)
           / BOOTP(op=1, chaddr=_mac_bytes(PHONE))
           / DHCP(options=[("message-type", 3), ("requested_addr", "10.20.1.55"),
                           ("hostname", b"ilyas-iphone"), ("param_req_list", [1, 121, 3, 6, 15, 114, 119, 252]), "end"]))
    obs = agent.observation_from_packet(pkt)
    assert obs["ip_address"] == "10.20.1.55"           # original sent 0.0.0.0 here
    assert obs["mac_address"] == PHONE
    assert obs["dhcp_fingerprint"] == "1,121,3,6,15,114,119,252"
    assert obs["hostname"] == "ilyas-iphone"


def test_dhcp_ack_reports_client_not_server():
    server = "00:00:5E:00:53:01"
    pkt = (Ether(src=server) / IP(src="10.20.1.1") / UDP(sport=67, dport=68)
           / BOOTP(op=2, yiaddr="10.20.1.77", chaddr=_mac_bytes(PHONE)) / DHCP(options=[("message-type", 5), "end"]))
    obs = agent.observation_from_packet(pkt)
    assert obs["mac_address"] == PHONE and obs["ip_address"] == "10.20.1.77"


def test_mdns_printer_services():
    printer = "00:17:A4:11:22:33"
    pkt = Ether(bytes(Ether(src=printer) / IP(src="10.10.5.21", dst="224.0.0.251") / UDP(sport=5353, dport=5353)
           / DNS(qr=1, an=DNSRR(rrname="_ipp._tcp.local.", type="PTR", rdata="HP._ipp._tcp.local."))))
    obs = agent.observation_from_packet(pkt)
    assert obs["mdns_services"] == ["_ipp._tcp.local"] and obs["ip_address"] == "10.10.5.21"


def test_dedup_is_per_source_so_dhcp_fingerprint_survives_arp():
    agent._seen.clear()
    arp = {"mac_address": PHONE, "source": "ARP"}
    dhcp = {"mac_address": PHONE, "source": "DHCP"}
    assert agent.should_report(arp, now=1000)
    assert agent.should_report(dhcp, now=1001)          # original dropped this
    assert not agent.should_report(arp, now=1100)
    assert agent.should_report(arp, now=1000 + agent.REPORT_INTERVAL_SEC + 1)


def test_failed_reports_are_queued(monkeypatch):
    agent._queue.clear()
    monkeypatch.setattr(agent, "_post", lambda obs: False)
    agent.report({"mac_address": PHONE, "source": "ARP"})
    assert len(agent._queue) == 1
