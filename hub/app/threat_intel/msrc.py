"""Windows patch data from Microsoft's Security Update Guide (MSRC CVRF API v3.0).

Each monthly CVRF document lists, for every CVE and every Windows product, the KB that
fixes it and the OS build that contains the fix ("FixedBuild", e.g. 10.0.19045.7846).
Windows updates are cumulative, so a machine is patched for a CVE once its build
number & UBR reach that FixedBuild. That's the same "installed < fixed" comparison the
Linux side uses, which keeps Windows inside the deterministic matcher.

Hotpatch remediations are ignored: hotpatch-enrolled machines run their own build
line, and mixing the two would mark ordinary machines as patched too early.
"""
import logging
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

import httpx

log = logging.getLogger("dcc.msrc")

API = "https://api.msrc.microsoft.com/cvrf/v3.0"
VENDOR_FIX = 2
SEVERITY = 3
FIX_SUBTYPES = {"Security Update", "Monthly Rollup"}
PRIORITY = {"critical": "critical", "important": "high", "moderate": "medium", "low": "low"}

SERVER_BY_BUILD = {
    9200: "Windows Server 2012", 9600: "Windows Server 2012 R2", 14393: "Windows Server 2016",
    17763: "Windows Server 2019", 20348: "Windows Server 2022", 26100: "Windows Server 2025",
}
ARCH = {"AMD64": "x64-based", "ARM64": "ARM64-based", "X86": "32-bit"}


def product_name(info: dict) -> Optional[str]:
    """MSRC product name (lower-case) for the registry values the WinRM inventory reads.

    info keys: CurrentBuild, UBR, DisplayVersion, ReleaseId, InstallationType, Arch.
    """
    try:
        build = int(str(info.get("CurrentBuild", "")).strip())
    except ValueError:
        return None
    install_type = str(info.get("InstallationType") or "").lower()
    if install_type.startswith("server"):
        name = SERVER_BY_BUILD.get(build)
        if not name:
            return None
        if "core" in install_type:
            name += " (Server Core installation)"
        return name.lower()
    version = info.get("DisplayVersion") or info.get("ReleaseId")
    arch = ARCH.get(str(info.get("Arch") or "").upper())
    if not version or not arch:
        return None
    family = 11 if build >= 22000 else 10
    return f"windows {family} version {version} for {arch} systems".lower()


def installed_build(info: dict) -> Optional[str]:
    """"19045.7846" from CurrentBuild + UBR. Only build & revision are compared, because
    the major.minor prefix differs between families (6.3 for 2012 R2, 10.0 for the rest)."""
    try:
        return f"{int(info['CurrentBuild'])}.{int(info.get('UBR') or 0)}"
    except (KeyError, TypeError, ValueError):
        return None


def _build_tail(fixed_build: str) -> Optional[str]:
    parts = fixed_build.strip().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 3 and all(p.isdigit() for p in parts[-2:]) else None


def parse_cvrf(doc: dict, products: set[str]) -> list[dict]:
    """Advisory rows for the given products (lower-case MSRC names)."""
    names = {p["ProductID"]: p["Value"].lower() for p in doc.get("ProductTree", {}).get("FullProductName", [])}
    wanted = {pid for pid, n in names.items() if n in products}
    rows: list[dict] = []
    if not wanted:
        return rows
    for vuln in doc.get("Vulnerability", []):
        cve = vuln.get("CVE")
        if not cve:
            continue
        title = (vuln.get("Title") or {}).get("Value", "")
        severity = {}
        for t in vuln.get("Threats", []):
            if t.get("Type") == SEVERITY:
                value = ((t.get("Description") or {}).get("Value") or "").lower()
                for pid in t.get("ProductID", []):
                    severity[pid] = PRIORITY.get(value)
        cvss = {}
        for s in vuln.get("CVSSScoreSets", []):
            for pid in s.get("ProductID", []):
                cvss[pid] = s.get("BaseScore")
        for rem in vuln.get("Remediations", []):
            if rem.get("Type") != VENDOR_FIX or rem.get("SubType") not in FIX_SUBTYPES:
                continue
            fixed = _build_tail(rem.get("FixedBuild") or "")
            kb = ((rem.get("Description") or {}).get("Value") or "").strip()
            if not fixed or not kb.isdigit():
                continue
            for pid in rem.get("ProductID", []):
                if pid not in wanted:
                    continue
                rows.append({
                    "source": "msrc", "advisory_id": f"KB{kb}/{cve}", "cve_ids": [cve],
                    "ecosystem": "windows", "package": names[pid], "range_index": 0,
                    "scheme": "generic", "introduced": None, "fixed": fixed,
                    "summary": f"{title} (fixed by KB{kb})", "cvss_score": cvss.get(pid),
                    "distro_priority": severity.get(pid),
                })
    return rows


def recent_document_ids(client: httpx.Client, months: int, now: Optional[datetime] = None) -> list[str]:
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=31 * months)
    resp = client.get(f"{API}/updates", headers={"Accept": "application/json"})
    resp.raise_for_status()
    ids = []
    for item in resp.json().get("value", []):
        released = item.get("InitialReleaseDate", "")
        try:
            when = datetime.fromisoformat(released.replace("Z", "+00:00"))
        except ValueError:
            continue
        if when >= cutoff:
            ids.append((when, item["ID"]))
    return [i for _, i in sorted(ids)]


def fetch_windows_advisories(client: httpx.Client, products: set[str], months: int = 12) -> Iterable[dict]:
    """One CVRF document per month (about 20 MB each), filtered to the fleet's products."""
    for doc_id in recent_document_ids(client, months):
        resp = client.get(f"{API}/cvrf/{doc_id}", headers={"Accept": "application/json"}, timeout=180)
        if resp.status_code != 200:
            log.warning("MSRC %s returned %s; skipped", doc_id, resp.status_code)
            continue
        rows = parse_cvrf(resp.json(), products)
        log.info("MSRC %s: %d rows for %d products", doc_id, len(rows), len(products))
        yield from rows
