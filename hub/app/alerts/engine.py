from typing import Literal, Optional

DispatchTier = Literal["INSTANT_PUSH", "DAILY_DIGEST", "DASHBOARD_ONLY"]


SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

# The vendor's own rating sets a floor one step below it. KEV, EPSS & exposure still
# decide whether something reaches CRITICAL and pages someone at 2am.
VENDOR_FLOOR = {"critical": "HIGH", "high": "MEDIUM"}
TIER_MIN_SCORE = {"CRITICAL": 80.0, "HIGH": 60.0, "MEDIUM": 35.0, "LOW": 0.0}


def vendor_severity(distro_priority: Optional[str], cvss: Optional[float]) -> Optional[str]:
    """Worst of the distro's priority (Ubuntu: negligible..critical) and the CVSS base score band."""
    ranks = {"negligible": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    best = ranks.get((distro_priority or "").lower(), -1)
    if cvss is not None:
        best = max(best, 4 if cvss >= 9.0 else 3 if cvss >= 7.0 else 2 if cvss >= 4.0 else 1)
    return {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "negligible"}.get(best)


def calculate_composite_risk_score(
    in_cisa_kev: bool,
    epss_score: float,
    internet_exposed: bool,
    asset_criticality: int,
    vendor_severity: Optional[str] = None,
) -> tuple[float, str]:
    """
    Composite Risk Score (0-100):
    - CISA KEV active exploitation: +40
    - FIRST EPSS probability (0.0-1.0): up to +30
    - Internet Exposure: +15
    - Asset Criticality (1-15): up to +15

    Then a floor from the vendor's rating: critical is at least HIGH, high is at least
    MEDIUM. Without it, a brand-new critical CVE with no EPSS score yet came out LOW.
    """
    score = 0.0
    if in_cisa_kev:
        score += 40.0
    score += max(0.0, min(1.0, epss_score)) * 30.0
    if internet_exposed:
        score += 15.0
    score += max(1, min(15, asset_criticality))
    score = round(min(100.0, score), 2)

    if score >= 80 or in_cisa_kev:
        severity = "CRITICAL"
        # KEV forces CRITICAL even on an internal box with a middling EPSS; lift the
        # number with it so the score and the tier never disagree
        score = max(score, TIER_MIN_SCORE["CRITICAL"])
    elif score >= 60:
        severity = "HIGH"
    elif score >= 35:
        severity = "MEDIUM"
    else:
        severity = "LOW"
    floor = VENDOR_FLOOR.get((vendor_severity or "").lower())
    if floor and SEVERITY_ORDER.index(floor) > SEVERITY_ORDER.index(severity):
        severity = floor
        # Lift the number to the tier's lower bound too, so sorting by score
        # never puts a HIGH below a MEDIUM
        score = max(score, TIER_MIN_SCORE[floor])
    return score, severity


def determine_dispatch_tier(severity: str, in_cisa_kev: bool, is_rogue_wired: bool = False) -> DispatchTier:
    if severity == "CRITICAL" or in_cisa_kev or is_rogue_wired:
        return "INSTANT_PUSH"
    if severity == "HIGH":
        return "DAILY_DIGEST"
    return "DASHBOARD_ONLY"
