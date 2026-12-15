"""Agent-report load test against a running hub.

Simulates N stores, each with D devices. Every device sends the reports a real
store agent would on first sight (ARP, then DHCP, then mDNS for some), with all
stores reporting at once. A share of devices fire 2 reports at the same instant,
the way ARP and DHCP often land together, to exercise the "new device" race.

  python tools/loadtest/ingest_load.py --url https://localhost:8443 --ca certs/ca.crt \
      --stores 125 --devices 40 --concurrency 64

Tokens are created directly in the hub database (DATABASE_URL must point at it),
so run this only against a test install.
"""
import argparse
import asyncio
import os
import random
import statistics
import sys
import time

import httpx

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "hub"))


def make_tokens(stores: list[str]) -> dict[str, str]:
    from app.auth import create_agent_token
    from app.database import get_sessionmaker
    with get_sessionmaker()() as db:
        tokens = {s: create_agent_token(db, s) for s in stores}
        db.commit()
    return tokens


def device_reports(store_no: int, site: str, n: int) -> list[list[dict]]:
    """One list of reports per device, sent in order."""
    devices = []
    for d in range(n):
        mac = f"00:1B:21:{store_no // 256:02X}:{store_no % 256:02X}:{d:02X}"
        ip = f"10.{store_no % 250}.{20 + d // 200}.{d % 200 + 10}"
        reports = [{"site_id": site, "ip_address": ip, "mac_address": mac, "source": "arp"},
                   {"site_id": site, "ip_address": ip, "mac_address": mac, "hostname": f"dev-{store_no}-{d}",
                    "dhcp_fingerprint": "1,3,6,15,31,33,43,44,46,47,119,121,249,252", "vlan_id": 20}]
        if d % 5 == 0:
            reports.append({"site_id": site, "ip_address": ip, "mac_address": mac,
                            "mdns_services": ["_workstation._tcp.local"]})
        devices.append(reports)
    return devices


async def run(args) -> None:
    stores = [f"LOAD-{i:03d}" for i in range(1, args.stores + 1)]
    tokens = make_tokens(stores)
    latencies: list[float] = []
    codes: dict[int, int] = {}
    sem = asyncio.Semaphore(args.concurrency)

    async with httpx.AsyncClient(base_url=args.url, verify=args.ca or True, timeout=30,
                                 limits=httpx.Limits(max_connections=args.concurrency)) as client:
        async def send(site: str, body: dict) -> None:
            body = {k: v for k, v in body.items() if k != "source"}
            async with sem:
                t = time.perf_counter()
                try:
                    r = await client.post("/api/v1/ingest/passive", json=body,
                                          headers={"Authorization": f"Bearer {tokens[site]}"})
                    code = r.status_code
                except httpx.HTTPError:
                    code = 0
                latencies.append(time.perf_counter() - t)
                codes[code] = codes.get(code, 0) + 1

        async def device(site: str, reports: list[dict], race: bool) -> None:
            if race:   # first two reports at the same instant
                await asyncio.gather(send(site, reports[0]), send(site, reports[1]))
                rest = reports[2:]
            else:
                rest = reports
            for body in rest:
                await send(site, body)

        rnd = random.Random(7)
        jobs = []
        for i, site in enumerate(stores, start=1):
            for reports in device_reports(i, site, args.devices):
                jobs.append(device(site, reports, rnd.random() < args.race_share))
        rnd.shuffle(jobs)
        start = time.perf_counter()
        await asyncio.gather(*jobs)
        elapsed = time.perf_counter() - start

    total = len(latencies)
    lat = sorted(latencies)
    print(f"stores={args.stores} devices={args.stores * args.devices} reports={total} "
          f"elapsed={elapsed:.1f}s throughput={total / elapsed:.0f}/s")
    print(f"latency ms: p50={statistics.median(lat) * 1000:.0f} p95={lat[int(total * .95)] * 1000:.0f} "
          f"p99={lat[int(total * .99)] * 1000:.0f} max={lat[-1] * 1000:.0f}")
    print(f"status codes: {dict(sorted(codes.items()))}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="https://localhost:8443")
    ap.add_argument("--ca", default="")
    ap.add_argument("--stores", type=int, default=125)
    ap.add_argument("--devices", type=int, default=40)
    ap.add_argument("--concurrency", type=int, default=64)
    ap.add_argument("--race-share", type=float, default=0.2)
    asyncio.run(run(ap.parse_args()))
