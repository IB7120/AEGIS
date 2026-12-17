"""Celery worker and beat schedule for the hub.

Nightly (Sydney time): refresh threat intel, scan every approved asset, match,
rebuild fleet alerts and send notifications. Each step can also be queued by hand:
  celery -A app.celery_app:celery call app.celery_app.run_full_cycle
"""
import logging

import httpx
from celery import Celery, chain, chord, group
from celery.exceptions import SoftTimeLimitExceeded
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
    "quarantine-sweep": {
        # Store agents report new devices all day; don't wait for the nightly cycle
        "task": "app.celery_app.quarantine_sweep",
        "schedule": crontab(minute="*/2"),
    },
    "news-refresh": {
        # Vulnerability news tab: government, vendor and press feeds, every 30 minutes
        "task": "app.celery_app.refresh_news",
        "schedule": crontab(minute="*/30"),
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
    from app.meraki import service as meraki

    with _session() as db, _http() as client:
        # Meraki firmware first, so this run already fetches NVD ranges for it
        try:
            meraki_result = meraki.run_sync(db)
            db.commit()
        except Exception as exc:          # a Meraki outage must not stop the cycle
            log.warning("Meraki sync failed, keeping the last firmware inventory: %s", exc)
            db.rollback()
            meraki_result = {"error": str(exc)[:200]}
        packages, cpes = pipeline.fleet_inventory(db)
        result = {"kev": pipeline.refresh_kev(db, client)}
        db.commit()
        result["distro"] = pipeline.refresh_distro_advisories(db, client, packages)
        db.commit()
        result["nvd"] = pipeline.refresh_cpe_advisories(db, client, cpes)
        db.commit()
        result["msrc"] = pipeline.refresh_windows_advisories(db, client, pipeline.windows_products(db))
        db.commit()
        result["meraki"] = meraki_result
    log.info("Threat intel refreshed: %s", result)
    return result


class _VaultUnavailable:
    def __init__(self, reason: str) -> None:
        self.reason = reason

    def get_readonly_credential(self, zone: str, protocol: str) -> dict:
        raise RuntimeError(f"Vault unavailable: {self.reason}")


def _vault():
    """One Vault login per site task, not per host. If Vault is down or unset, nmap
    still runs & each credentialed host records why its inventory was skipped."""
    from app.scanner.vault_client import ZoneVaultClient

    try:
        return ZoneVaultClient()
    except Exception as exc:  # noqa: BLE001
        log.warning("Vault unavailable, credentialed scans skipped: %s", exc)
        return _VaultUnavailable(str(exc))


def _scan_one_site(site_id: str, vault, progress: dict | None = None) -> dict:
    from app import pipeline

    progress = progress if progress is not None else {}
    progress.update(site_id=site_id, scanned=0, with_errors=0)
    with _session() as db:
        for asset in pipeline.scannable_assets(db, site_id):
            if pipeline.scan_asset(db, asset, vault=vault):
                progress["with_errors"] += 1
            progress["scanned"] += 1
            db.commit()      # per host, so a time-out keeps every host finished before it
    return progress


SCAN_SITE_SOFT_LIMIT = settings.scan_site_minutes * 60


@celery.task(soft_time_limit=SCAN_SITE_SOFT_LIMIT, time_limit=SCAN_SITE_SOFT_LIMIT + 300)
def scan_site(site_id: str) -> dict:
    """Scan one store's approved assets, one host at a time.

    Hosts inside a store stay sequential on purpose: they share the store's WAN link,
    & nmap runs at -T2. Stores run side by side, up to the worker's --concurrency.
    Never raises: a chord skips its callback if any header task fails, & one broken
    store must not stop the nightly evaluate for the other 124.

    The soft limit (SCAN_SITE_MINUTES, default 120) ends a slow store cleanly with the
    hosts it finished. Under the old 60-minute hard limit a 40-host store at about a
    minute of nmap per host could be killed outright, & a killed task cancels the chord.
    """
    progress: dict = {"site_id": site_id, "scanned": 0, "with_errors": 0}
    try:
        return _scan_one_site(site_id, _vault(), progress)
    except SoftTimeLimitExceeded:
        log.warning("Scan of %s hit the %d-minute limit after %d hosts", site_id,
                    settings.scan_site_minutes, progress["scanned"])
        return {**progress, "failed": f"time limit after {progress['scanned']} hosts"}
    except Exception as exc:  # noqa: BLE001
        log.exception("Scan of %s failed", site_id)
        return {**progress, "failed": str(exc)[:500]}


@celery.task
def summarise_scans(results: list[dict]) -> dict:
    failed = sorted(r["site_id"] for r in results if r.get("failed"))
    summary = {"sites": len(results), "scanned": sum(r["scanned"] for r in results),
               "with_errors": sum(r["with_errors"] for r in results), "failed_sites": failed}
    log.info("Fleet scan finished: %s", summary)
    return summary


@celery.task
def scan_fleet() -> dict:
    """Every site in this one process, one after another. For a manual run; the
    nightly cycle fans out with scan_site instead."""
    from app import pipeline

    vault = _vault()
    with _session() as db:
        sites = pipeline.scannable_sites(db)
    return summarise_scans([_scan_one_site(s, vault) for s in sites])


@celery.task
def evaluate_and_alert() -> dict:
    """Match every asset, rebuild fleet alerts, refresh EPSS and notify on changes."""
    from app import pipeline
    from app.alerts.dispatch import notify_changes

    with _session() as db, _http() as client:
        def checkpoint():
            db.commit()
            db.expunge_all()
        open_total = pipeline.evaluate_fleet(db, checkpoint)
        try:
            pipeline.refresh_epss(db, client)
            db.commit()
        except httpx.HTTPError as exc:
            log.warning("EPSS refresh failed, scoring without it: %s", exc)
            db.rollback()
        changes = pipeline.rebuild_alerts(db)
        db.commit()
        proposed = _quarantine_pass(db, client)
        sent = notify_changes(db, changes, client)
        db.commit()
        for alert, _ in changes:
            if settings.llm_enabled and alert.severity in ("CRITICAL", "HIGH"):
                generate_remediation.delay(alert.id)
    return {"open_findings": open_total, "alert_changes": len(changes), "notifications": sent,
            "quarantine_proposed": proposed}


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
        proposed = _quarantine_pass(db, client)
        sent = notify_changes(db, changes, client)
        db.commit()
    return {"alert_changes": len(changes), "notifications": sent, "quarantine_proposed": proposed}


def _quarantine_pass(db, client) -> int:
    """Quarantine pass per QUARANTINE_AUTO_MODE (off / dry_run / live), then alerts."""
    from app.meraki.service import notify_quarantine, run_auto_quarantine
    result = run_auto_quarantine(db)
    db.commit()
    notify_quarantine(client, result["events"])
    return result["blocked"] + result["dry_run"] + result["proposed"]


@celery.task
def quarantine_sweep() -> int:
    """Every 2 minutes: unapproved devices on business VLANs and KEV-flagged devices."""
    with _session() as db, _http() as client:
        return _quarantine_pass(db, client)


@celery.task
def refresh_news() -> dict:
    from app.news import feeds

    with _session() as db, _http() as client:
        result = feeds.refresh(db, client)
        db.commit()
    log.info("News feeds read: %s", result)
    return result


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
def notify_ip_conflict(site_id: str, mac: str, old_ip: str, new_ip: str, hostname: str | None = None) -> int:
    from app.alerts.dispatch import notify_ip_conflict as send

    with _http() as client:
        return send(client, site_id, mac, old_ip, new_ip, hostname)


@celery.task
def notify_security(line: str, title: str, severity: str = "HIGH") -> int:
    from app.alerts.dispatch import notify_security_event

    with _http() as client:
        return notify_security_event(client, line, title, severity)


@celery.task
def run_full_cycle():
    """Intel -> scan -> match/alert, each step only after the previous one finishes."""
    return build_cycle(_scannable_sites()).apply_async().id


def _scannable_sites() -> list[str]:
    from app import pipeline

    with _session() as db:
        return pipeline.scannable_sites(db)


def build_cycle(sites: list[str]):
    """refresh_intel, then one scan_site per store in parallel, then evaluate once
    every store has finished (a chord waits for all of them)."""
    if not sites:
        return chain(refresh_intel.si(), evaluate_and_alert.si())
    scans = chord(group(scan_site.si(s) for s in sites), summarise_scans.s())
    return chain(refresh_intel.si(), scans, evaluate_and_alert.si())
