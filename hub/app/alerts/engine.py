import httpx
from typing import Dict, List, Literal
from app.config import settings
from app.database import AlertStatus, FleetAlert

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


def upsert_fleet_alert(
    existing_alerts: Dict[str, FleetAlert],
    cve_id: str,
    generic_asset_role: str,
    site_id: str,
    asset_id: int,
    in_cisa_kev: bool,
    epss_score: float,
    internet_exposed: bool,
    asset_criticality: int,
) -> tuple[FleetAlert, bool]:
    """
    Deduplicates identical findings across 120+ sites into a single FleetAlert.
    Returns (alert, should_notify) — only notifies on state transitions.
    """
    dedup_key = f"{cve_id}::{generic_asset_role}"
    score, severity = calculate_composite_risk_score(
        in_cisa_kev, epss_score, internet_exposed, asset_criticality
    )

    if dedup_key in existing_alerts:
        alert = existing_alerts[dedup_key]
        if site_id not in alert.affected_site_ids:
            alert.affected_site_ids = [*alert.affected_site_ids, site_id]
        if asset_id not in alert.affected_asset_ids:
            alert.affected_asset_ids = [*alert.affected_asset_ids, asset_id]
        alert.title = f"{cve_id} affecting {len(alert.affected_asset_ids)} {generic_asset_role}s across {len(alert.affected_site_ids)} sites"
        alert.composite_risk_score = max(alert.composite_risk_score, score)
        # Re-open if previously resolved
        state_changed = False
        if alert.status == AlertStatus.RESOLVED:
            alert.status = AlertStatus.NEW
            state_changed = True
        return alert, state_changed

    new_alert = FleetAlert(
        dedup_key=dedup_key,
        cve_id=cve_id,
        generic_asset_role=generic_asset_role,
        affected_site_ids=[site_id],
        affected_asset_ids=[asset_id],
        title=f"{cve_id} affecting 1 {generic_asset_role} across 1 site",
        composite_risk_score=score,
        severity=severity,
        in_cisa_kev=in_cisa_kev,
        epss_score=epss_score,
        status=AlertStatus.NEW,
    )
    existing_alerts[dedup_key] = new_alert
    return new_alert, True


async def dispatch_instant_push(alert: FleetAlert) -> None:
    payload = {
        "text": (
            f"[{alert.severity}] {alert.title} | "
            f"Risk Score: {alert.composite_risk_score}/100 | "
            f"CISA KEV: {'YES' if alert.in_cisa_kev else 'NO'}"
        )
    }
    async with httpx.AsyncClient(timeout=10) as client:
        if settings.teams_webhook_url:
            await client.post(settings.teams_webhook_url, json=payload)
        if settings.slack_webhook_url:
            await client.post(settings.slack_webhook_url, json=payload)
