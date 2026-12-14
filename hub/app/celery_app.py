"""Celery worker and beat schedule for the hub.

Fix 1 only registers the threat-intel refresh. Scan, matching and digest
tasks get added when the pipeline is wired (fix 4 in the review doc).
"""
import asyncio
import json

from celery import Celery
from celery.schedules import crontab

from app.config import settings

celery = Celery("dcc", broker=settings.redis_url, backend=settings.redis_url)
celery.conf.update(timezone="Australia/Sydney", enable_utc=True)

celery.conf.beat_schedule = {
    "refresh-cisa-kev": {
        "task": "app.celery_app.refresh_cisa_kev",
        "schedule": crontab(minute=15, hour="*/6"),
    },
}


@celery.task
def refresh_cisa_kev() -> int:
    """Pull the CISA KEV list and cache the CVE IDs in Redis."""
    from app.threat_intel.feeds import fetch_cisa_kev

    kev = asyncio.run(fetch_cisa_kev())
    celery.backend.client.set("dcc:kev_cve_ids", json.dumps(sorted(kev)))
    return len(kev)
