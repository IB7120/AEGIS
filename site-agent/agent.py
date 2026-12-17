"""Layer 1 passive site agent. Listens only; never sends a packet onto the store network.

Captures ARP, DHCP and mDNS, turns each into an observation, and reports it to the
hub over HTTPS with this store's agent token. It also watches ARP requests for one device
asking for many addresses in a minute (a host or port scan) and reports that as an event. Reports that fail are queued in
memory and retried, so a VPN drop doesn't lose the devices seen meanwhile.
"""
import logging
import os
import threading
import time
from collections import deque

import requests
from scapy.all import ARP, BOOTP, DHCP, DNS, DNSRR, IP, IPv6, UDP, Dot1Q, Ether, sniff

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("site-agent")

SITE_ID = os.getenv("SITE_ID", "STORE-001")
HUB_URL = os.getenv("HUB_API_URL", "https://hub.internal.retail.local:8443").rstrip("/")
AGENT_TOKEN = os.getenv("AGENT_API_TOKEN", "")
INTERFACE = os.getenv("CAPTURE_INTERFACE", "eth0")
# Path to the internal CA that signed the hub certificate; True = system trust store
CA_BUNDLE = os.getenv("HUB_CA_BUNDLE") or True

REPORT_INTERVAL_SEC = 300          # per device and source: don't re-report the same fact more often
RETRY_INTERVAL_SEC = 30
MAX_QUEUE = 5000                   # observations kept while the hub is unreachable

# A host or port scan makes the scanning machine's kernel ARP for every address it touches,
# and ARP requests are broadcast, so this passive listener sees them on any switch port.
# One MAC asking for this many different addresses inside the window is reported as a sweep.
SWEEP_DISTINCT_TARGETS = int(os.getenv("SWEEP_DISTINCT_TARGETS", "25"))
SWEEP_WINDOW_SEC = int(os.getenv("SWEEP_WINDOW_SEC", "60"))
SWEEP_REPORT_EVERY_SEC = 600       # per device: one report per 10 minutes while it keeps going
SWEEP_MAX_TRACKED = 4096           # devices tracked at once; the oldest drop out first

DHCP_REQUEST_TYPES = {1, 3, 8}     # DISCOVER, REQUEST, INFORM (client -> server)
DHCP_ACK = 5

_seen: dict[tuple[str, str], float] = {}
_queue: deque = deque(maxlen=MAX_QUEUE)
_lock = threading.Lock()
_session = requests.Session()
# The agent talks only to the hub; ignore any proxy settings in the environment
_session.trust_env = False
# Client certificate for mTLS (scripts/issue-agent-cert.sh). CN must equal SITE_ID.
AGENT_CERT_FILE = os.getenv("AGENT_CERT_FILE", "")
AGENT_KEY_FILE = os.getenv("AGENT_KEY_FILE", "")
if AGENT_CERT_FILE and AGENT_KEY_FILE:
    _session.cert = (AGENT_CERT_FILE, AGENT_KEY_FILE)


def _dhcp_options(dhcp_layer) -> dict:
    opts = {}
    for opt in dhcp_layer.options:
        if isinstance(opt, tuple) and len(opt) >= 2:
            opts[opt[0]] = opt[1]
    return opts


def _decode(value) -> str:
    return value.decode("utf-8", errors="ignore") if isinstance(value, bytes) else str(value)


def _chaddr_mac(bootp) -> str:
    raw = bytes(bootp.chaddr)[:6]
    return ":".join(f"{b:02X}" for b in raw)


def observation_from_packet(pkt) -> dict | None:
    """Pure function: packet in, observation dict out (or None). Unit-tested without a NIC."""
    if not pkt.haslayer(Ether):
        return None
    vlan_id = int(pkt[Dot1Q].vlan) if pkt.haslayer(Dot1Q) else None
    base = {"site_id": SITE_ID, "vlan_id": vlan_id}

    if pkt.haslayer(ARP) and pkt[ARP].op in (1, 2):
        ip = pkt[ARP].psrc
        if not ip or ip == "0.0.0.0":
            return None
        return {**base, "source": "ARP", "mac_address": pkt[ARP].hwsrc.upper(), "ip_address": ip}

    if pkt.haslayer(DHCP) and pkt.haslayer(BOOTP):
        bootp, opts = pkt[BOOTP], _dhcp_options(pkt[DHCP])
        msg_type = opts.get("message-type")
        # Clients send from 0.0.0.0, and the Ethernet source of a server reply is the server.
        # The device's own MAC is always in chaddr.
        mac = _chaddr_mac(bootp)
        if bootp.op == 1 and msg_type in DHCP_REQUEST_TYPES:
            ip = opts.get("requested_addr") or (bootp.ciaddr if bootp.ciaddr != "0.0.0.0" else "0.0.0.0")
            prl = opts.get("param_req_list")
            fingerprint = ",".join(str(x) for x in prl) if isinstance(prl, (list, tuple)) else None
            hostname = _decode(opts["hostname"])[:253] if "hostname" in opts else None
            return {**base, "source": "DHCP", "mac_address": mac, "ip_address": str(ip),
                    "dhcp_fingerprint": fingerprint, "hostname": hostname}
        if bootp.op == 2 and msg_type == DHCP_ACK and bootp.yiaddr != "0.0.0.0":
            return {**base, "source": "DHCP_ACK", "mac_address": mac, "ip_address": bootp.yiaddr}
        return None

    if pkt.haslayer(UDP) and pkt[UDP].sport == 5353 and pkt.haslayer(DNS):
        services = []
        dns = pkt[DNS]
        answers = dns.an if isinstance(dns.an, list) else [dns.an[i] for i in range(dns.ancount or 0)]
        for rr in answers or []:
            if isinstance(rr, DNSRR) and rr.rrname:
                services.append(_decode(rr.rrname).rstrip(".")[:128])
        if not services:
            return None
        ip = pkt[IP].src if pkt.haslayer(IP) else (pkt[IPv6].src if pkt.haslayer(IPv6) else None)
        if not ip:
            return None
        return {**base, "source": "MDNS", "mac_address": pkt[Ether].src.upper(), "ip_address": ip,
                "mdns_services": sorted(set(services))[:32]}   # the hub's per-report limits
    return None


class SweepDetector:
    """Counts the distinct addresses each MAC ARP-requests inside a sliding window.

    Normal devices ask for their gateway, a printer, a few peers: well under 25 a minute.
    nmap -sn, a TCP connect scan across a /24, or an AI pen-test agent's scanner asks for
    every address in turn. Gratuitous ARP (asking for its own IP) and DHCP probes (sender
    0.0.0.0) are skipped. Memory is bounded by SWEEP_MAX_TRACKED."""

    def __init__(self, threshold: int = SWEEP_DISTINCT_TARGETS, window: int = SWEEP_WINDOW_SEC,
                 report_every: int = SWEEP_REPORT_EVERY_SEC, max_tracked: int = SWEEP_MAX_TRACKED):
        self.threshold, self.window, self.report_every, self.max_tracked = threshold, window, report_every, max_tracked
        self._targets: dict[str, dict[str, float]] = {}
        self._reported: dict[str, float] = {}
        self._lock = threading.Lock()

    def observe(self, mac: str, src_ip: str, target_ip: str, vlan_id, now: float | None = None) -> dict | None:
        if not src_ip or src_ip == "0.0.0.0" or not target_ip or target_ip == src_ip:
            return None
        now = time.time() if now is None else now
        with self._lock:
            seen = self._targets.pop(mac, None) or {}
            self._targets[mac] = seen          # re-insert: most recently active last
            seen[target_ip] = now
            cutoff = now - self.window
            for ip in [ip for ip, t in seen.items() if t < cutoff]:
                del seen[ip]
            while len(self._targets) > self.max_tracked:
                oldest = next(iter(self._targets))
                del self._targets[oldest]
                self._reported.pop(oldest, None)
            if len(seen) < self.threshold:
                return None
            last = self._reported.get(mac)
            if last is not None and now - last < self.report_every:
                return None
            self._reported[mac] = now
            sample = sorted(seen, key=seen.get)[-10:]
            return {"site_id": SITE_ID, "kind": "arp_sweep", "mac_address": mac, "ip_address": src_ip,
                    "vlan_id": vlan_id, "distinct_targets": len(seen), "window_seconds": self.window,
                    "sample_targets": sample, "source": "EVENT"}


_sweeps = SweepDetector()


def sweep_from_packet(pkt, detector: SweepDetector | None = None) -> dict | None:
    if not (pkt.haslayer(Ether) and pkt.haslayer(ARP)) or pkt[ARP].op != 1:
        return None
    vlan_id = int(pkt[Dot1Q].vlan) if pkt.haslayer(Dot1Q) else None
    return (detector or _sweeps).observe(pkt[ARP].hwsrc.upper(), pkt[ARP].psrc, pkt[ARP].pdst, vlan_id)


def should_report(obs: dict, now: float | None = None) -> bool:
    """Dedup per device AND source, so a phone's DHCP fingerprint isn't dropped
    just because its ARP arrived first (the original keyed on MAC alone)."""
    now = time.time() if now is None else now
    key = (obs["mac_address"], obs["source"])
    with _lock:
        last = _seen.get(key)
        if last is not None and now - last < REPORT_INTERVAL_SEC:
            return False
        _seen[key] = now
        return True


def _post(obs: dict) -> bool:
    payload = {k: v for k, v in obs.items() if k != "source" and v is not None}
    path = "/api/v1/ingest/event" if obs.get("source") == "EVENT" else "/api/v1/ingest/passive"
    try:
        resp = _session.post(
            f"{HUB_URL}{path}",
            json=payload,
            headers={"Authorization": f"Bearer {AGENT_TOKEN}"},
            verify=CA_BUNDLE,
            timeout=5,
        )
    except requests.RequestException as exc:
        logger.warning("Hub unreachable (%s); queued %s", exc.__class__.__name__, obs["mac_address"])
        return False
    if resp.status_code in (401, 403):
        # A bad token or certificate won't fix itself by retrying; drop it and say so loudly
        logger.error("Hub rejected this agent for %s (%s: %s). Check AGENT_API_TOKEN, SITE_ID and "
                     "the client certificate in AGENT_CERT_FILE.", SITE_ID, resp.status_code, resp.text[:200])
        return True
    if resp.status_code == 422:
        # The hub refused a malformed field (a crafted hostname, say). Retrying sends the same bytes,
        # so drop it rather than let it sit in the retry queue
        logger.warning("Hub refused the report for %s as malformed: %s", obs["mac_address"], resp.text[:200])
        return True
    if resp.status_code >= 300:
        logger.warning("Hub returned %s for %s; queued", resp.status_code, obs["mac_address"])
        return False
    return True


def report(obs: dict) -> None:
    if not _post(obs):
        _queue.append(obs)


def _retry_loop() -> None:
    while True:
        time.sleep(RETRY_INTERVAL_SEC)
        pending = len(_queue)
        for _ in range(pending):
            try:
                obs = _queue.popleft()
            except IndexError:
                break
            if not _post(obs):
                _queue.appendleft(obs)
                break


def handle_packet(pkt) -> None:
    sweep = sweep_from_packet(pkt)
    if sweep:
        logger.warning("ARP sweep on %s: %s asked for %d addresses in %d s", SITE_ID, sweep["mac_address"],
                       sweep["distinct_targets"], sweep["window_seconds"])
        report(sweep)
    obs = observation_from_packet(pkt)
    if obs and should_report(obs):
        report(obs)


def main() -> None:
    if not AGENT_TOKEN:
        raise SystemExit("AGENT_API_TOKEN is not set. Create one on the hub with: python -m app.manage create-agent-token " + SITE_ID)
    logger.info("Passive listener on %s for %s, reporting to %s", INTERFACE, SITE_ID, HUB_URL)
    threading.Thread(target=_retry_loop, daemon=True).start()
    sniff(
        iface=INTERFACE,
        filter="arp or (udp and (port 67 or port 68 or port 5353))",
        prn=handle_packet,
        store=False,
    )


if __name__ == "__main__":
    main()
