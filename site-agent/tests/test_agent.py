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


# --- ARP sweep detection ---------------------------------------------------------------

SCANNER = "00:0C:29:AB:CD:EF"


def _who_has(target, src="10.20.1.66", mac=SCANNER, vlan=None):
    l2 = Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
    if vlan is not None:
        l2 = l2 / Dot1Q(vlan=vlan)
    return l2 / ARP(op=1, hwsrc=mac, psrc=src, pdst=target)


def test_scan_across_a_subnet_is_reported_once():
    d = agent.SweepDetector(threshold=25, window=60, report_every=600)
    events = [agent.sweep_from_packet(_who_has(f"10.20.1.{n}", vlan=20), d) for n in range(1, 60)]
    hits = [e for e in events if e]
    assert len(hits) == 1
    ev = hits[0]
    assert ev["kind"] == "arp_sweep" and ev["mac_address"] == SCANNER and ev["ip_address"] == "10.20.1.66"
    assert ev["distinct_targets"] == 25 and ev["vlan_id"] == 20 and len(ev["sample_targets"]) == 10


def test_normal_chatter_is_not_a_sweep():
    d = agent.SweepDetector(threshold=25, window=60)
    # A PC asking for its gateway, a printer & a file server, over and over
    for n in range(200):
        assert agent.sweep_from_packet(_who_has(["10.20.1.1", "10.20.1.21", "10.20.1.5"][n % 3]), d) is None


def test_slow_scan_outside_the_window_is_not_counted():
    d = agent.SweepDetector(threshold=25, window=60)
    for n in range(100):
        assert d.observe(SCANNER, "10.20.1.66", f"10.20.1.{n}", None, now=1000.0 + n * 5) is None


def test_gratuitous_arp_and_dhcp_probes_are_skipped():
    d = agent.SweepDetector(threshold=2, window=60)
    assert d.observe(SCANNER, "10.20.1.66", "10.20.1.66", None) is None     # gratuitous
    assert d.observe(SCANNER, "0.0.0.0", "10.20.1.7", None) is None          # DHCP conflict probe
    assert agent.sweep_from_packet(Ether() / ARP(op=2, hwsrc=SCANNER, psrc="10.20.1.66", pdst="10.20.1.1"), d) is None


def test_reports_again_after_the_quiet_period_and_memory_is_bounded():
    d = agent.SweepDetector(threshold=3, window=60, report_every=600, max_tracked=10)
    assert [d.observe(SCANNER, "10.0.0.9", f"10.0.0.{n}", None, now=0.0 + n) for n in range(3)][-1]
    assert d.observe(SCANNER, "10.0.0.9", "10.0.0.50", None, now=100.0) is None
    for n in range(3):
        ev = d.observe(SCANNER, "10.0.0.9", f"10.0.1.{n}", None, now=700.0 + n)
    assert ev is not None
    for n in range(50):
        d.observe(f"00:00:00:00:01:{n:02X}", "10.0.0.8", "10.0.0.1", None)
    assert len(d._targets) <= 10


def test_sweep_events_go_to_the_event_endpoint(monkeypatch):
    sent = []

    class Resp:
        status_code = 200
        text = ""

    monkeypatch.setattr(agent._session, "post", lambda url, json, **kw: sent.append((url, json)) or Resp())
    d = agent.SweepDetector(threshold=2, window=60)
    agent.sweep_from_packet(_who_has("10.20.1.1"), d)
    ev = agent.sweep_from_packet(_who_has("10.20.1.2"), d)
    assert agent._post(ev)
    url, body = sent[0]
    assert url.endswith("/api/v1/ingest/event") and "source" not in body
