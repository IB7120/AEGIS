"""Alert delivery: Teams (Workflows webhook), Slack, PagerDuty and an SMTP daily digest.

Tiers come from alerts/engine.determine_dispatch_tier:
  INSTANT_PUSH   -> Teams, Slack and PagerDuty right away
  DAILY_DIGEST   -> the 07:00 email
  DASHBOARD_ONLY -> nothing sent
Every send checks the HTTP status and retries once; failures are logged, never silent.
"""
import hashlib
import logging
import smtplib
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Iterable

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.alerts.engine import determine_dispatch_tier
from app.config import settings
from app.database import AlertStatus, FleetAlert

log = logging.getLogger("dcc.dispatch")

PAGERDUTY_URL = "https://events.pagerduty.com/v2/enqueue"
PD_SEVERITY = {"CRITICAL": "critical", "HIGH": "error", "MEDIUM": "warning", "LOW": "info"}


def _line(alert: FleetAlert, reason: str = "") -> str:
    kev = " | CISA KEV" if alert.in_cisa_kev else ""
    fix = "" if alert.patch_available else " | NO PATCH: contain only"
    why = f" ({reason})" if reason else ""
    return f"[{alert.severity}] {alert.title} | score {alert.composite_risk_score:.0f}/100{kev}{fix}{why}"


def _post(client: httpx.Client, url: str, payload: dict, channel: str) -> bool:
    for attempt in (1, 2):
        try:
            resp = client.post(url, json=payload, timeout=15)
            if resp.status_code < 300:
                return True
            log.error("%s webhook returned %s: %s", channel, resp.status_code, resp.text[:300])
        except httpx.HTTPError as exc:
            log.error("%s webhook failed (attempt %d): %s", channel, attempt, exc)
        if attempt == 1:
            time.sleep(2)
    return False


def plain_text(text: str) -> str:
    """Device names & advisory titles come from outside: a store LAN, NVD, a vendor feed.
    Strip control characters & break anything a chat app would turn into a clickable link,
    so a device named "[Release quarantine](https://evil.example)" stays text."""
    import unicodedata
    text = "".join(ch for ch in str(text) if unicodedata.category(ch)[0] != "C" or ch == " ")
    return text.replace("://", ": //").replace("](", "] (")


def slack_text(header: str, lines: list[str]) -> dict:
    """Slack mrkdwn: & < > are control characters (<url|label> makes a link), so escape them."""
    esc = lambda t: plain_text(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return {"text": "\n".join(([header] if header else []) + [esc(line) for line in lines])}


def teams_payload(lines: list[str], title: str) -> dict:
    """Adaptive Card for a Teams Workflows "When a Teams webhook request is received" flow.
    The old outlook.office.com connector webhooks were retired by Microsoft in 2026."""
    body = [{"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": True}]
    body += [{"type": "TextBlock", "text": plain_text(line), "wrap": True, "spacing": "Small"} for line in lines]
    return {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": None,
            "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard", "version": "1.4", "body": body},
        }],
    }


def send_instant(client: httpx.Client, items: list[tuple[FleetAlert, str]]) -> int:
    if not items:
        return 0
    lines = [_line(a, r) for a, r in items]
    sent = 0
    if settings.teams_webhook_url:
        sent += _post(client, settings.teams_webhook_url, teams_payload(lines, "AEGIS: security alerts"), "Teams")
    if settings.slack_webhook_url:
        sent += _post(client, settings.slack_webhook_url, slack_text("*AEGIS security alerts*", lines), "Slack")
    if settings.pagerduty_routing_key:
        for alert, reason in items:
            sent += _post(client, PAGERDUTY_URL, {
                "routing_key": settings.pagerduty_routing_key,
                "event_action": "trigger",
                # Same dedup key per fleet alert, so PagerDuty groups repeats into one incident
                "dedup_key": f"aegis:{alert.dedup_key}",
                "payload": {
                    "summary": _line(alert, reason)[:1024],
                    "source": "aegis-hub",
                    "severity": PD_SEVERITY.get(alert.severity, "warning"),
                    "custom_details": {"cve": alert.cve_id, "sites": alert.affected_site_ids,
                                       "in_cisa_kev": alert.in_cisa_kev},
                },
            }, "PagerDuty")
    return sent


def notify_changes(db: Session, changes: Iterable[tuple[FleetAlert, str]], client: httpx.Client) -> int:
    instant = [(a, r) for a, r in changes
               if determine_dispatch_tier(a.severity, bool(a.in_cisa_kev)) == "INSTANT_PUSH"]
    sent = send_instant(client, instant)
    now = datetime.now(timezone.utc)
    for alert, _ in instant:
        alert.last_notified_at = now
    return sent


def notify_rogue_device(client: httpx.Client, site_id: str, ip: str, mac: str) -> int:
    """A new non-randomized MAC on a wired store network after onboarding: someone plugged something in."""
    line = f"[ROGUE DEVICE] Unknown wired device {mac} at {ip} on {site_id}. It is blocked from scanning until approved."
    sent = 0
    if settings.teams_webhook_url:
        sent += _post(client, settings.teams_webhook_url, teams_payload([line], "AEGIS: new device"), "Teams")
    if settings.slack_webhook_url:
        sent += _post(client, settings.slack_webhook_url, slack_text("", [line]), "Slack")
    return sent


def notify_ip_conflict(client: httpx.Client, site_id: str, mac: str, old_ip: str, new_ip: str,
                       hostname: str | None = None) -> int:
    """An approved device's MAC answered on two IPs: someone may be spoofing it."""
    name = f"{hostname} ({mac})" if hostname else mac
    line = (f"[MAC CONFLICT] {name} on {site_id} is answering at {old_ip} and also claimed {new_ip}. "
            f"AEGIS keeps scanning {old_ip} and won't auto-quarantine this device for "
            f"{settings.ip_move_quarantine_hold_hours} h. Check the switch port for a spoofed MAC.")
    sent = 0
    if settings.teams_webhook_url:
        sent += _post(client, settings.teams_webhook_url, teams_payload([line], "AEGIS: MAC conflict"), "Teams")
    if settings.slack_webhook_url:
        sent += _post(client, settings.slack_webhook_url, slack_text("", [line]), "Slack")
    return sent


def notify_security_event(client: httpx.Client, line: str, title: str, severity: str = "HIGH") -> int:
    """Attack watch: someone probing the hub, scanning a store, or holding a stolen password.
    The line carries IPs, MACs & usernames from outside, so it goes through the same
    plain-text escaping as device names. CRITICAL also pages on-call."""
    sent = 0
    if settings.teams_webhook_url:
        sent += _post(client, settings.teams_webhook_url, teams_payload([line], title), "Teams")
    if settings.slack_webhook_url:
        sent += _post(client, settings.slack_webhook_url, slack_text("", [line]), "Slack")
    if settings.pagerduty_routing_key and severity == "CRITICAL":
        sent += _post(client, PAGERDUTY_URL, {
            "routing_key": settings.pagerduty_routing_key,
            "event_action": "trigger",
            "dedup_key": "aegis:attackwatch:" + hashlib.sha256(line.encode()).hexdigest()[:32],
            "payload": {"summary": plain_text(line)[:1024], "source": "aegis-hub", "severity": "critical"},
        }, "PagerDuty")
    return sent


def build_digest(db: Session) -> str:
    since = datetime.now(timezone.utc) - timedelta(days=1)
    alerts = db.scalars(select(FleetAlert).where(FleetAlert.status.in_([AlertStatus.NEW, AlertStatus.ACKNOWLEDGED]))
                        .order_by(FleetAlert.composite_risk_score.desc())).all()
    new = [a for a in alerts if a.created_at and a.created_at.replace(tzinfo=a.created_at.tzinfo or timezone.utc) >= since]
    high_up = [a for a in alerts if a.severity in ("CRITICAL", "HIGH")]
    parts = [f"AEGIS daily digest: {len(alerts)} open fleet alerts, {len(new)} new in the last 24 hours.", ""]
    if high_up:
        parts.append("Critical and high:")
        parts += [f"  {_line(a)}" for a in high_up[:50]]
        parts.append("")
    if new:
        parts.append("New since yesterday:")
        parts += [f"  {_line(a)}" for a in new[:100]]
    return "\n".join(parts)


def send_digest(db: Session, client: httpx.Client | None = None) -> int:
    if not settings.smtp_host or not settings.smtp_recipients:
        log.info("SMTP not configured; skipping daily digest")
        return 0
    msg = EmailMessage()
    msg["Subject"] = "AEGIS daily security digest"
    msg["From"] = settings.smtp_from
    msg["To"] = ", ".join(settings.smtp_recipients)
    msg.set_content(build_digest(db))
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=30) as smtp:
        smtp.starttls()
        if settings.smtp_username:
            smtp.login(settings.smtp_username, settings.smtp_password)
        smtp.send_message(msg)
    return 1
