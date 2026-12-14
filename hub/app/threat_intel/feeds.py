import httpx
from typing import Dict, List, Set
from app.config import settings

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
GHSA_API_URL = "https://api.github.com/advisories"


async def fetch_cisa_kev() -> Set[str]:
    async with httpx.AsyncClient(timeout=20) as client:
        resp = await client.get(CISA_KEV_URL)
        resp.raise_for_status()
        data = resp.json()
        return {item["cveID"] for item in data.get("vulnerabilities", [])}


async def fetch_first_epss(cve_ids: List[str]) -> Dict[str, float]:
    if not cve_ids:
        return {}
    results: Dict[str, float] = {}
    async with httpx.AsyncClient(timeout=20) as client:
        for i in range(0, len(cve_ids), 50):
            batch = ",".join(cve_ids[i : i + 50])
            resp = await client.get(FIRST_EPSS_URL, params={"cve": batch})
            resp.raise_for_status()
            for row in resp.json().get("data", []):
                results[row["cve"]] = float(row.get("epss", 0.0))
    return results


async def fetch_nvd_for_cpe(cpe_name: str) -> List[dict]:
    """Queries NVD v2 strictly for CPEs present in live retail inventory (discards irrelevant noise)."""
    headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.get(NVD_API_URL, params={"cpeName": cpe_name}, headers=headers)
        resp.raise_for_status()
        return resp.json().get("vulnerabilities", [])
