"""Celery worker and beat schedule for the hub.

Nightly (Sydney time): refresh threat intel, scan every approved asset, match,
rebuild fleet alerts and send notifications. Each step can also be queued by hand:
  celery -A app.celery_app:celery call app.celery_app.run_full_cycle
"""
import logging

import httpx
from celery import Celery, chain
from celery.schedules import crontab

from app.config import settings

log = logging.getLogger("dcc.tasks")

celery = Celery("dcc", broker=settings.redis_url, backend=settings.redis_url)
celery.conf.update(
    timezone="Australia/Sydney",
    enable_utc=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    # Store-level scans are slow on purpose (-T2, 20 pkt/s); give them room
    task_time_limit=60 * 60,
)

celery.conf.beat_schedule = {
    "nightly-cycle": {
        "task": "app.celery_app.run_full_cycle",
        "schedule": crontab(minute=0, hour=1),
    },
    "kev-refresh": {
        # KEV changes during the day; picking it up early can escalate alerts before the nightly run
        "task": "app.celery_app.refresh_kev_and_realert",
        "schedule": crontab(minute=20, hour="7-19/2"),
    },
    "daily-digest": {
        "task": "app.celery_app.send_daily_digest",
        "schedule": crontab(minute=0, hour=7),
    },
}


def _session():
    from app.database import get_sessionmaker

    return get_sessionmaker()()


def _http() -> httpx.Client:
    return httpx.Client(timeout=httpx.Timeout(60.0, read=300.0), follow_redirects=True,
                        headers={"User-Agent": "aegis-security-hub"})


@celery.task
def refresh_intel() -> dict:
    """KEV, distro advisories and NVD ranges for everything the fleet runs."""
    from app import pipeline

    with _session() as db, _http() as client:
        packages, cpes = pipeline.fleet_inventory(db)
        result = {"kev": pipeline.refresh_kev(db, client)}
        db.commit()
        result["distro"] = pipeline.refresh_distro_advisories(db, client, packages)
        db.commit()
        result["nvd"] = pipeline.refresh_cpe_advisories(db, client, cpes)
        db.commit()
        result["msrc"] = pipeline.refresh_windows_advisories(db, client, pipeline.windows_products(db))
        db.commit()
    log.info("Threat intel refreshed: %s", result)
    return result


class _VaultUnavailable:
    def __init__(self, reason: str) -> None:
        self.reason = reason

    def get_readonly_credential(self, zone: str, protocol: str) -> dict:
        raise RuntimeError(f"Vault unavailable: {self.reason}")


@celery.task
def scan_fleet() -> dict:
    from app import pipeline
    from app.scanner.vault_client import ZoneVaultClient

    # One Vault login per cycle, not per host. If Vault is down or unset, nmap still
    # runs and each credentialed host records why its inventory was skipped.
    try:
        vault = ZoneVaultClient()
    except Exception as exc:  # noqa: BLE001
        log.warning("Vault unavailable, credentialed scans skipped: %s", exc)
        vault = _VaultUnavailable(str(exc))

    scanned, errors = 0, 0
    with _session() as db:
        for asset in pipeline.scannable_assets(db):
            if pipeline.scan_asset(db, asset, vault=vault):
                errors += 1
            scanned += 1
            db.commit()
    return {"scanned": scanned, "with_errors": errors}


@celery.task
def evaluate_and_alert() -> dict:
    """Match every asset, rebuild fleet alerts, refresh EPSS and notify on changes."""
    from app import pipeline
    from app.alerts.dispatch import notify_changes

    with _session() as db, _http() as client:
        open_total = 0
        from sqlalchemy import select
        from app.database import Asset

        for asset in db.scalars(select(Asset)).all():
            open_count, _ = pipeline.evaluate_asset(db, asset)
            open_total += open_count
        db.commit()
        try:
            pipeline.refresh_epss(db, client)
            db.commit()
        except httpx.HTTPError as exc:
            log.warning("EPSS refresh failed, scoring without it: %s", exc)
            db.rollback()
        changes = pipeline.rebuild_alerts(db)
        db.commit()
        sent = notify_changes(db, changes, client)
        db.commit()
        for alert, _ in changes:
            if settings.llm_enabled and alert.severity in ("CRITICAL", "HIGH"):
                generate_remediation.delay(alert.id)
    return {"open_findings": open_total, "alert_changes": len(changes), "notifications": sent}


@celery.task(autoretry_for=(httpx.HTTPError,), retry_backoff=60, max_retries=3)
def generate_remediation(alert_id: int) -> bool:
    from app import pipeline
    from app.database import FleetAlert

    with _session() as db:
        alert = db.get(FleetAlert, alert_id)
        if alert is None:
            return False
        stored = pipeline.remediate_alert(db, alert)
        db.commit()
        return stored


@celery.task
def refresh_kev_and_realert() -> dict:
    from app import pipeline
    from app.alerts.dispatch import notify_changes

    with _session() as db, _http() as client:
        pipeline.refresh_kev(db, client)
        db.commit()
        changes = pipeline.rebuild_alerts(db)
        db.commit()
        sent = notify_changes(db, changes, client)
        db.commit()
    return {"alert_changes": len(changes), "notifications": sent}


@celery.task
def send_daily_digest() -> int:
    from app.alerts.dispatch import send_digest

    with _session() as db, _http() as client:
        sent = send_digest(db, client)
        db.commit()
    return sent


@celery.task
def notify_rogue(site_id: str, ip: str, mac: str) -> int:
    from app.alerts.dispatch import notify_rogue_device

    with _http() as client:
        return notify_rogue_device(client, site_id, ip, mac)


@celery.task
def run_full_cycle():
    """Intel -> scan -> match/alert, each step only after the previous one finishes."""
    return chain(refresh_intel.si(), scan_fleet.si(), evaluate_and_alert.si()).apply_async().id
