from dataclasses import dataclass
from typing import Dict, List, Optional, Set

from app.vuln_engine.cpe import parse_cpe
from app.vuln_engine.versions import compare


@dataclass
class AdvisoryRecord:
    cve_id: str
    cpe_prefix: str                 # e.g., "cpe:2.3:a:openssl:openssl:"
    package_name: Optional[str]     # e.g., "openssl"
    fixed_version: Optional[str]    # None indicates Zero-Day / No official patch
    os_backport_fixed: Dict[str, str]  # e.g., {"ubuntu-22.04": "3.0.2-0ubuntu1.18"}
    public_advisory_text: str
    cvss_score: float
    in_cisa_kev: bool = False
    epss_score: float = 0.0


@dataclass
class VerifiedFinding:
    cve_id: str
    package_or_cpe: str
    installed_version: str
    fixed_version: Optional[str]
    patch_available: bool
    in_cisa_kev: bool
    epss_score: float
    public_advisory_text: str


def _is_older(installed: str, fixed: str, scheme: str = "generic") -> bool:
    """True if installed is strictly older than fixed, using real dpkg/rpm rules."""
    return compare(scheme, installed, fixed) < 0


def _scheme_for(os_family: str) -> str:
    fam = os_family.lower()
    if fam.startswith(("ubuntu", "debian")):
        return "deb"
    if fam.startswith(("rhel", "centos", "rocky", "alma", "fedora")):
        return "rpm"
    return "generic"


def evaluate_asset_vulnerabilities(
    os_family: str,
    cpes: List[str],
    installed_packages: Dict[str, str],
    advisories: List[AdvisoryRecord],
    kev_cve_set: Set[str],
    epss_map: Dict[str, float],
) -> List[VerifiedFinding]:
    """
    100% Deterministic vulnerability matching. Zero LLM calls.
    Checks OS security backports first to eliminate false positives on Ubuntu/Debian/RHEL.
    """
    findings: List[VerifiedFinding] = []

    for adv in advisories:
        in_kev = adv.in_cisa_kev or (adv.cve_id in kev_cve_set)
        epss = epss_map.get(adv.cve_id, adv.epss_score)

        # Path A: Authenticated package match with OS backport verification
        if adv.package_name and adv.package_name in installed_packages:
            inst_ver = installed_packages[adv.package_name]
            backport_fix = adv.os_backport_fixed.get(os_family.lower())

            if backport_fix:
                vulnerable = _is_older(inst_ver, backport_fix, _scheme_for(os_family))
                effective_fix = backport_fix
            elif adv.fixed_version is None:
                vulnerable = True  # Confirmed zero-day affecting package with no patch yet
                effective_fix = None
            elif _scheme_for(os_family) != "generic":
                # Distro package with no distro advisory for this release: an upstream
                # version number says nothing about backported fixes, so don't guess.
                continue
            else:
                vulnerable = _is_older(inst_ver, adv.fixed_version)
                effective_fix = adv.fixed_version

            if vulnerable:
                findings.append(VerifiedFinding(
                    cve_id=adv.cve_id,
                    package_or_cpe=adv.package_name,
                    installed_version=inst_ver,
                    fixed_version=effective_fix,
                    patch_available=effective_fix is not None,
                    in_cisa_kev=in_kev,
                    epss_score=epss,
                    public_advisory_text=adv.public_advisory_text,
                ))
            continue

        # Path B: Unauthenticated CPE match
        adv_cpe = parse_cpe(adv.cpe_prefix + "*")
        for raw in cpes:
            cpe = parse_cpe(raw)  # accepts Nmap's CPE 2.2 and NVD's 2.3
            if cpe is None or adv_cpe is None or cpe.product_key != adv_cpe.product_key:
                continue
            inst_ver = cpe.version
            if not inst_ver:
                continue
            cpe = cpe.to_23()
            if adv.fixed_version is None:
                vulnerable = True
            else:
                vulnerable = _is_older(inst_ver, adv.fixed_version)
            if vulnerable:
                findings.append(VerifiedFinding(
                    cve_id=adv.cve_id,
                    package_or_cpe=cpe,
                    installed_version=inst_ver,
                    fixed_version=adv.fixed_version,
                    patch_available=adv.fixed_version is not None,
                    in_cisa_kev=in_kev,
                    epss_score=epss,
                    public_advisory_text=adv.public_advisory_text,
                ))

    return findings
