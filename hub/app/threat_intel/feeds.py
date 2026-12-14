"""Curated, structured threat-intel feeds. Synchronous so Celery tasks can call them directly."""
import time
from typing import Dict, Iterable, List, Set

import httpx

from app.config import settings
from app.vuln_engine.cpe import parse_cpe

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# CISA publishes the same catalog to GitHub; used if cisa.gov is unreachable from the hub
CISA_KEV_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"

# NVD allows 5 requests per 30 s without a key, 50 with one
_NVD_DELAY_SEC = 0.7 if settings.nvd_api_key else 6.5
_EPSS_BATCH = 100


def fetch_cisa_kev(client: httpx.Client) -> Dict[str, str]:
    """CVE ID -> date added to KEV."""
    last_exc: Exception | None = None
    for url in (CISA_KEV_URL, CISA_KEV_MIRROR):
        try:
            resp = client.get(url, timeout=30)
            resp.raise_for_status()
            return {v["cveID"]: v.get("dateAdded", "") for v in resp.json().get("vulnerabilities", [])}
        except (httpx.HTTPError, ValueError) as exc:
            last_exc = exc
    raise RuntimeError(f"CISA KEV unavailable from both sources: {last_exc}")


def fetch_first_epss(client: httpx.Client, cve_ids: Iterable[str]) -> Dict[str, float]:
    ids = sorted(set(cve_ids))
    results: Dict[str, float] = {}
    for i in range(0, len(ids), _EPSS_BATCH):
        resp = client.get(FIRST_EPSS_URL, params={"cve": ",".join(ids[i:i + _EPSS_BATCH])}, timeout=30)
        resp.raise_for_status()
        for row in resp.json().get("data", []):
            results[row["cve"]] = float(row.get("epss", 0.0))
    return results


def _best_cvss(cve: dict) -> float | None:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key, []):
            score = m.get("cvssData", {}).get("baseScore")
            if score is not None:
                return float(score)
    return None


def parse_nvd_cve(item: dict, product_key: str) -> List[dict]:
    """Advisory rows for the cpeMatch ranges in one NVD CVE that hit vendor:product."""
    cve = item.get("cve", {})
    cve_id = cve.get("id", "")
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    cvss = _best_cvss(cve)
    rows: List[dict] = []
    idx = 0
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                cpe = parse_cpe(m.get("criteria", ""))
                if cpe is None or cpe.product_key != product_key:
                    continue
                start_inc, start_exc = m.get("versionStartIncluding"), m.get("versionStartExcluding")
                end_exc, end_inc = m.get("versionEndExcluding"), m.get("versionEndIncluding")
                exact = [cpe.version] if cpe.version and not any((start_inc, start_exc, end_exc, end_inc)) else []
                rows.append({
                    "source": "nvd",
                    "advisory_id": cve_id,
                    "cve_ids": [cve_id],
                    "ecosystem": "cpe",
                    "package": product_key,
                    "range_index": idx,
                    "scheme": "generic",
                    "introduced": start_inc or start_exc,
                    "introduced_inclusive": start_exc is None,
                    "fixed": end_exc,
                    "last_affected": end_inc,
                    "versions": exact,
                    "summary": desc[:4000],
                    "cvss_score": cvss,
                })
                idx += 1
    return rows


def fetch_nvd_for_cpe(client: httpx.Client, cpe23: str) -> List[dict]:
    """Queries NVD only for CPEs actually present in the fleet's inventory."""
    cpe = parse_cpe(cpe23)
    if cpe is None or not cpe.version:
        return []
    headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
    rows: List[dict] = []
    start = 0
    while True:
        resp = client.get(NVD_API_URL, params={"cpeName": cpe.to_23(), "startIndex": start},
                          headers=headers, timeout=60)
        resp.raise_for_status()
        body = resp.json()
        for item in body.get("vulnerabilities", []):
            rows.extend(parse_nvd_cve(item, cpe.product_key))
        start += body.get("resultsPerPage", 0)
        time.sleep(_NVD_DELAY_SEC)
        if not body.get("resultsPerPage") or start >= body.get("totalResults", 0):
            return rows


def kev_cve_set(kev: Dict[str, str]) -> Set[str]:
    return set(kev)
