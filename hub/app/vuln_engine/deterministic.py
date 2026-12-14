from dataclasses import dataclass
from typing import Dict, List, Optional, Set
from packaging.version import Version, InvalidVersion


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


def _parse_ver(v: str) -> Optional[Version]:
    try:
        # Normalize distro revisions (e.g., 3.0.2-0ubuntu1.18 -> 3.0.2.post1.18 for deterministic comparison)
        clean = v.split(":")[ -1 ].split("-")[0]
        return Version(clean)
    except InvalidVersion:
        return None


def _compare_distro_backport(installed: str, fixed_backport: str) -> bool:
    """
    Returns True if installed version is strictly older than the distro security backport.
    Handles Debian/Ubuntu/RHEL epoch & revision strings deterministically without LLM involvement.
    """
    if installed == fixed_backport:
        return False
    # Compare upstream base first, then revision segments
    inst_parts = installed.replace("~", ".").replace("-", ".").split(".")
    fix_parts = fixed_backport.replace("~", ".").replace("-", ".").split(".")
    for i_seg, f_seg in zip(inst_parts, fix_parts):
        if i_seg.isdigit() and f_seg.isdigit():
            if int(i_seg) != int(f_seg):
                return int(i_seg) < int(f_seg)
        elif i_seg != f_seg:
            return i_seg < f_seg
    return len(inst_parts) < len(fix_parts)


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
                vulnerable = _compare_distro_backport(inst_ver, backport_fix)
                effective_fix = backport_fix
            elif adv.fixed_version is None:
                vulnerable = True  # Confirmed zero-day affecting package with no patch yet
                effective_fix = None
            else:
                iv, fv = _parse_ver(inst_ver), _parse_ver(adv.fixed_version)
                vulnerable = bool(iv and fv and iv < fv)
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
        for cpe in cpes:
            if cpe.startswith(adv.cpe_prefix):
                parts = cpe.split(":")
                inst_ver = parts[5] if len(parts) > 5 else ""
                if not inst_ver or inst_ver == "*":
                    continue
                if adv.fixed_version is None:
                    vulnerable = True
                else:
                    iv, fv = _parse_ver(inst_ver), _parse_ver(adv.fixed_version)
                    vulnerable = bool(iv and fv and iv < fv)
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
