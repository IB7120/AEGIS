from typing import Literal

DispatchTier = Literal["INSTANT_PUSH", "DAILY_DIGEST", "DASHBOARD_ONLY"]


def calculate_composite_risk_score(
    in_cisa_kev: bool,
    epss_score: float,
    internet_exposed: bool,
    asset_criticality: int,
) -> tuple[float, str]:
    """
    Composite Risk Score (0-100):
    - CISA KEV active exploitation: +40
    - FIRST EPSS probability (0.0-1.0): up to +30
    - Internet Exposure: +15
    - Asset Criticality (1-15): up to +15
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
    elif score >= 60:
        severity = "HIGH"
    elif score >= 35:
        severity = "MEDIUM"
    else:
        severity = "LOW"
    return score, severity


def determine_dispatch_tier(severity: str, in_cisa_kev: bool, is_rogue_wired: bool = False) -> DispatchTier:
    if severity == "CRITICAL" or in_cisa_kev or is_rogue_wired:
        return "INSTANT_PUSH"
    if severity == "HIGH":
        return "DAILY_DIGEST"
    return "DASHBOARD_ONLY"
