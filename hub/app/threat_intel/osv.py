"""Distro security advisories from OSV.dev's public data bucket.

Covers Ubuntu USNs, Debian DSAs/DLAs and Red Hat RHSAs with the exact fixed
package version per release, which is what backport-aware matching needs.
Each ecosystem is one zip of JSON records:
https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip
"""
import json
import tempfile
import zipfile
from typing import Iterable, Iterator
from urllib.parse import quote

import httpx

OSV_BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"

# os_release value (from /etc/os-release) -> how OSV names that release
def ecosystem_prefixes(os_release: str) -> tuple[str, list[str]]:
    """Returns (OSV top-level ecosystem, accepted ecosystem prefixes)."""
    distro, _, version = os_release.partition("-")
    if distro == "ubuntu":
        return "Ubuntu", [f"Ubuntu:{version}:LTS", f"Ubuntu:{version}"]
    if distro == "debian":
        return "Debian", [f"Debian:{version.split('.')[0]}"]
    if distro in {"rhel", "redhat"}:
        major = version.split(".")[0]
        return "Red Hat", [f"Red Hat:enterprise_linux:{major}::"]
    return "", []


def scheme_for(os_release: str) -> str:
    distro = os_release.partition("-")[0]
    if distro in {"ubuntu", "debian"}:
        return "deb"
    if distro in {"rhel", "redhat", "rocky", "almalinux", "centos"}:
        return "rpm"
    return "generic"


def _matches(ecosystem: str, prefixes: Iterable[str]) -> bool:
    for p in prefixes:
        if p.endswith("::") or p.endswith(":"):
            if ecosystem.startswith(p):
                return True
        elif ecosystem == p:
            return True
    return False


def _cve_ids(record: dict) -> list[str]:
    ids = list(record.get("upstream", [])) + list(record.get("aliases", []))
    if record.get("id", "").startswith("CVE-"):
        ids.append(record["id"])
    return sorted({i for i in ids if i.startswith("CVE-")})


def parse_record(record: dict, prefixes: list[str], scheme: str) -> Iterator[dict]:
    """Yields one advisory row per affected package range in the wanted releases."""
    cves = _cve_ids(record)
    priority = next((s.get("score", "").lower() for s in record.get("severity", [])
                     if s.get("type") in {"Ubuntu", "Debian", "Red Hat"}), None)
    summary = (record.get("summary") or record.get("details") or "")[:4000]
    for affected in record.get("affected", []):
        pkg = affected.get("package") or {}
        eco = pkg.get("ecosystem", "")
        if not _matches(eco, prefixes):
            continue
        versions = affected.get("versions", [])
        ranges = [r for r in affected.get("ranges", []) if r.get("type") == "ECOSYSTEM"] or [{"events": []}]
        for idx, rng in enumerate(ranges):
            introduced, fixed, last = None, None, None
            for ev in rng.get("events", []):
                introduced = ev.get("introduced", introduced)
                fixed = ev.get("fixed", fixed)
                last = ev.get("last_affected", last)
            if introduced is None and fixed is None and last is None and not versions:
                continue
            yield {
                "source": "osv",
                "advisory_id": record["id"][:64],
                "cve_ids": cves,
                "ecosystem": eco[:96],
                "package": pkg.get("name", "")[:255],
                "range_index": idx,
                "scheme": scheme,
                "introduced": introduced,
                "fixed": fixed,
                "last_affected": last,
                "versions": versions if idx == 0 else [],
                "summary": summary,
                "distro_priority": priority,
            }


def download_and_parse(osv_ecosystem: str, prefixes: list[str], scheme: str,
                       client: httpx.Client | None = None) -> Iterator[dict]:
    """Streams the ecosystem zip to a temp file (Ubuntu's is about 1 GB) and parses it."""
    url = f"{OSV_BUCKET}/{quote(osv_ecosystem)}/all.zip"
    own = client is None
    client = client or httpx.Client(timeout=httpx.Timeout(60.0, read=300.0), follow_redirects=True)
    try:
        with tempfile.NamedTemporaryFile(suffix=".zip") as tmp:
            with client.stream("GET", url) as resp:
                resp.raise_for_status()
                for chunk in resp.iter_bytes(1 << 20):
                    tmp.write(chunk)
            tmp.flush()
            with zipfile.ZipFile(tmp.name) as zf:
                for name in zf.namelist():
                    try:
                        record = json.loads(zf.read(name))
                    except (json.JSONDecodeError, KeyError):
                        continue
                    yield from parse_record(record, prefixes, scheme)
    finally:
        if own:
            client.close()
