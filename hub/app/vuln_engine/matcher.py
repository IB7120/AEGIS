"""Deterministic matching of an asset's inventory against stored advisories. No LLM involved."""
from dataclasses import dataclass
from typing import Iterable, Optional

from app.vuln_engine.cpe import parse_cpe
from app.vuln_engine.versions import compare


@dataclass
class AdvisoryRange:
    advisory_id: str
    cve_ids: list[str]
    package: str
    scheme: str
    introduced: Optional[str] = None
    introduced_inclusive: bool = True
    fixed: Optional[str] = None
    last_affected: Optional[str] = None
    versions: tuple[str, ...] = ()
    summary: str = ""
    priority: Optional[str] = None
    cvss: Optional[float] = None


@dataclass
class Match:
    cve_id: str
    advisory_id: str
    package_or_cpe: str
    installed_version: str
    fixed_version: Optional[str]
    patch_available: bool
    summary: str
    scheme: str = "generic"
    priority: Optional[str] = None
    cvss: Optional[float] = None


def version_in_range(installed: str, adv: AdvisoryRange) -> bool:
    if adv.versions and installed in adv.versions:
        return True
    has_bounds = adv.introduced is not None or adv.fixed is not None or adv.last_affected is not None
    if not has_bounds:
        return False
    if adv.introduced not in (None, "0"):
        c = compare(adv.scheme, installed, adv.introduced)
        if c < 0 or (c == 0 and not adv.introduced_inclusive):
            return False
    if adv.fixed is not None and compare(adv.scheme, installed, adv.fixed) >= 0:
        return False
    if adv.last_affected is not None and compare(adv.scheme, installed, adv.last_affected) > 0:
        return False
    # A range with only introduced=0 and no fix means every version is affected (unfixed)
    return True


def _expand(adv: AdvisoryRange, package_label: str, installed: str) -> list[Match]:
    cves = adv.cve_ids or [adv.advisory_id]
    return [
        Match(
            cve_id=cve,
            advisory_id=adv.advisory_id,
            package_or_cpe=package_label,
            installed_version=installed,
            fixed_version=adv.fixed,
            patch_available=adv.fixed is not None,
            summary=adv.summary,
            scheme=adv.scheme,
            priority=adv.priority,
            cvss=adv.cvss,
        )
        for cve in cves
        if cve.startswith(("CVE-", "DEMO-"))  # DEMO- only comes from app/demo.py seed data
    ]


def match_packages(installed: dict[str, str], advisories: Iterable[AdvisoryRange]) -> list[Match]:
    """installed: package name -> version, in the same naming the advisories use
    (deb source packages for Debian/Ubuntu, rpm names for Red Hat)."""
    out: list[Match] = []
    for adv in advisories:
        ver = installed.get(adv.package)
        if ver and version_in_range(ver, adv):
            out.extend(_expand(adv, adv.package, ver))
    return out


def match_cpes(cpes: Iterable[str], advisories: Iterable[AdvisoryRange]) -> list[Match]:
    """advisories carry package = "vendor:product" and scheme "generic"."""
    by_product: dict[str, list[AdvisoryRange]] = {}
    for adv in advisories:
        by_product.setdefault(adv.package, []).append(adv)
    out: list[Match] = []
    for raw in cpes:
        cpe = parse_cpe(raw)
        if cpe is None or not cpe.version:
            continue
        for adv in by_product.get(cpe.product_key, []):
            if version_in_range(cpe.version, adv):
                out.extend(_expand(adv, cpe.to_23(), cpe.version))
    return out


def dedupe(matches: Iterable[Match]) -> list[Match]:
    """One match per (CVE, package). Keeps the highest fix version, so the advice
    points at the release that closes every advisory for that CVE."""
    best: dict[tuple[str, str], Match] = {}
    for m in matches:
        key = (m.cve_id, m.package_or_cpe)
        cur = best.get(key)
        if cur is None or (m.fixed_version and not cur.fixed_version):
            best[key] = m
        elif cur.fixed_version and m.fixed_version and compare(m.scheme, m.fixed_version, cur.fixed_version) > 0:
            best[key] = m
    return list(best.values())
