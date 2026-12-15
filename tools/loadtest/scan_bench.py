"""Time the nightly evaluate step (match every asset, record findings, rebuild alerts)
at fleet scale, on Postgres, with real advisory data.

The fleet: 125 stores, each with 1 Ubuntu 24.04 back-of-house server and 3 Windows 10 22H2
workstations, plus 20 Ubuntu servers at head office. Every store also gets 36 passive
devices with no inventory, so the asset table holds 5,000+ rows like the real fleet.

Inputs (downloaded once, not committed):
  --osv-zip   OSV "Ubuntu" bucket all.zip   (https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip)
  --msrc-json one MSRC CVRF month as JSON   (https://api.msrc.microsoft.com/cvrf/v3.0/document/2026-Nov)
The Ubuntu package inventory comes from `dpkg-query` on the machine running the bench.

Run against an empty, migrated database:
  DATABASE_URL=postgresql+psycopg2://... python tools/loadtest/scan_bench.py --osv-zip u.zip --msrc-json nov.json
"""
from __future__ import annotations

import argparse
import json
import os
import pickle
import random
import subprocess
import sys
import time
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "hub"))

from sqlalchemy import func, select  # noqa: E402

from app import pipeline  # noqa: E402
from app.database import (Advisory, ApprovalStatus, Asset, AssetRole, FleetAlert, Finding,  # noqa: E402
                          get_sessionmaker)
from app.scanner.auth_readonly import parse_dpkg_output  # noqa: E402
from app.threat_intel import msrc, osv  # noqa: E402

WIN10 = "windows 10 version 22h2 for x64-based systems"


def ubuntu_rows(zip_path: str, sources: dict, cache: Path) -> list[dict]:
    if cache.exists():
        return pickle.loads(cache.read_bytes())
    _, prefixes = osv.ecosystem_prefixes("ubuntu-24.04")
    rows = []
    with zipfile.ZipFile(zip_path) as zf:
        for name in zf.namelist():
            rec = json.loads(zf.read(name))
            rows += [r for r in osv.parse_record(rec, prefixes, "deb") if r["package"] in sources]
    cache.write_bytes(pickle.dumps(rows))
    return rows


def seed(db, binaries: dict, sources: dict, stores: int, rng: random.Random) -> int:
    n = 0
    names = sorted(sources)
    for s in range(stores + 1):
        site = "HO" if s == stores else f"STORE-{s:03d}"
        linux = 20 if site == "HO" else 1
        for i in range(linux):
            # Each server misses a different ~5% of packages, so findings differ per host
            src = {k: v for k, v in sources.items() if rng.random() > 0.05}
            db.add(Asset(site_id=site, ip_address=f"10.{s % 250}.1.{10 + i}",
                         mac_address=f"02:00:{s // 256:02x}:{s % 256:02x}:01:{i:02x}",
                         role=AssetRole.HEAD_OFFICE_SERVER if site == "HO" else AssetRole.POS_BOH,
                         status=ApprovalStatus.APPROVED, os_release="ubuntu-24.04", package_scheme="deb",
                         installed_packages=binaries, source_packages=src, cpes=[]))
            n += 1
        if site != "HO":
            for w in range(3):
                build = f"19045.{7846 - rng.choice([0, 0, 1, 2])}"
                db.add(Asset(site_id=site, ip_address=f"10.{s % 250}.2.{10 + w}",
                             mac_address=f"02:00:{s // 256:02x}:{s % 256:02x}:02:{w:02x}",
                             role=AssetRole.WORKSTATION, status=ApprovalStatus.APPROVED,
                             os_release=pipeline.WINDOWS, installed_packages={WIN10: build}, cpes=[]))
                n += 1
            for p in range(36):
                db.add(Asset(site_id=site, ip_address=f"10.{s % 250}.3.{10 + p}",
                             mac_address=f"02:00:{s // 256:02x}:{s % 256:02x}:03:{p:02x}",
                             role=AssetRole.UNKNOWN, status=ApprovalStatus.APPROVED, cpes=[]))
                n += 1
    db.commit()
    return n


def evaluate(db) -> tuple[float, float, int]:
    t = time.perf_counter()
    def checkpoint():
        db.commit()
        db.expunge_all()
    pipeline.evaluate_fleet(db, checkpoint)  # same call the Celery task makes
    match_s = time.perf_counter() - t
    t = time.perf_counter()
    changes = pipeline.rebuild_alerts(db)
    db.commit()
    return match_s, time.perf_counter() - t, len(changes)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--osv-zip", required=True)
    ap.add_argument("--msrc-json", required=True)
    ap.add_argument("--stores", type=int, default=125)
    ap.add_argument("--cache", default="/tmp/scan_bench_osv.pkl")
    args = ap.parse_args()
    rng = random.Random(7)

    out = subprocess.run(["dpkg-query", "-W", "-f=${binary:Package}=${Version}=${source:Package}=${source:Version}\n"],
                         capture_output=True, text=True, check=True).stdout
    binaries, sources = parse_dpkg_output(out)
    rows = ubuntu_rows(args.osv_zip, sources, Path(args.cache))
    win_rows = msrc.parse_cvrf(json.loads(Path(args.msrc_json).read_text()), {WIN10})

    with get_sessionmaker()() as db:
        assert db.scalar(select(func.count(Asset.id))) == 0, "run against an empty database"
        _, prefixes = osv.ecosystem_prefixes("ubuntu-24.04")
        t = time.perf_counter()
        pipeline.store_advisories(db, "osv", pipeline._ecosystem_scope(prefixes), rows)
        pipeline.store_advisories(db, "msrc", Advisory.source == "msrc", win_rows)
        db.commit()
        print(f"advisories: {len(rows)} Ubuntu + {len(win_rows)} Windows rows stored in {time.perf_counter() - t:.1f}s")
        n = seed(db, binaries, sources, args.stores, rng)
        print(f"assets: {n} ({len(sources)} source packages per Ubuntu host)")

        for label in ("first cycle", "second cycle (nothing changed)"):
            m, r, c = evaluate(db)
            findings = db.scalar(select(func.count(Finding.id)))
            alerts = db.scalar(select(func.count(FleetAlert.id)))
            print(f"{label}: match+record {m:.1f}s, rebuild_alerts {r:.1f}s, "
                  f"{findings} findings, {alerts} alerts, {c} to notify")
    import resource
    print(f"peak memory: {resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024} MB")


if __name__ == "__main__":
    os.environ.setdefault("NO_PROXY", "*")
    main()
