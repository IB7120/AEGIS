"""Nightly cycle fan-out: one scan task per store, evaluate only after all of them."""
from app import celery_app as tasks
from app import pipeline
from app.database import ApprovalStatus, Asset


def test_cycle_scans_each_site_in_parallel_then_evaluates_once():
    cycle = tasks.build_cycle(["HO", "STORE-001", "STORE-002"])
    intel, scans = cycle.tasks           # Celery folds the step after a chord into its callback
    assert intel.task == "app.celery_app.refresh_intel"
    assert sorted(t.args[0] for t in scans.tasks) == ["HO", "STORE-001", "STORE-002"]
    assert all(t.task == "app.celery_app.scan_site" and t.immutable for t in scans.tasks)
    summarise, evaluate = scans.body.tasks
    assert summarise.task == "app.celery_app.summarise_scans"
    assert evaluate.task == "app.celery_app.evaluate_and_alert" and evaluate.immutable


def test_cycle_with_no_approved_assets_skips_the_chord():
    names = [t.task for t in tasks.build_cycle([]).tasks]
    assert names == ["app.celery_app.refresh_intel", "app.celery_app.evaluate_and_alert"]


def test_a_failing_store_returns_a_result_instead_of_raising(monkeypatch):
    """A chord drops its callback if any header task raises; that would skip the
    whole fleet's evaluate because of one store."""
    def boom(site_id, vault, progress=None):
        raise ConnectionError("store WAN down")
    monkeypatch.setattr(tasks, "_scan_one_site", boom)
    monkeypatch.setattr(tasks, "_vault", lambda: None)
    result = tasks.scan_site.run("STORE-077")
    assert result["failed"] == "store WAN down" and result["scanned"] == 0


def test_summary_counts_hosts_and_lists_failed_stores():
    out = tasks.summarise_scans.run([
        {"site_id": "STORE-001", "scanned": 5, "with_errors": 1},
        {"site_id": "STORE-002", "scanned": 0, "with_errors": 0, "failed": "timeout"},
        {"site_id": "HO", "scanned": 20, "with_errors": 0},
    ])
    assert out == {"sites": 3, "scanned": 25, "with_errors": 1, "failed_sites": ["STORE-002"]}


def test_site_scan_only_touches_that_sites_approved_assets(session_factory, monkeypatch):
    with session_factory() as db:
        for site, mac, status in [("STORE-001", "00:00:00:00:00:01", ApprovalStatus.APPROVED),
                                  ("STORE-001", "00:00:00:00:00:02", ApprovalStatus.PENDING_APPROVAL),
                                  ("STORE-002", "00:00:00:00:00:03", ApprovalStatus.APPROVED)]:
            db.add(Asset(site_id=site, ip_address="10.0.0.1", mac_address=mac, status=status))
        db.commit()
        assert pipeline.scannable_sites(db) == ["STORE-001", "STORE-002"]
    seen = []
    monkeypatch.setattr(tasks, "_session", session_factory)
    monkeypatch.setattr(pipeline, "scan_asset", lambda db, a, vault=None: seen.append(a.mac_address))
    assert tasks._scan_one_site("STORE-001", vault=None) == {"site_id": "STORE-001", "scanned": 1, "with_errors": 0}
    assert seen == ["00:00:00:00:00:01"]


def test_store_that_runs_out_of_time_keeps_finished_hosts(monkeypatch):
    from celery.exceptions import SoftTimeLimitExceeded

    def slow(site_id, vault, progress):
        progress.update(scanned=7, with_errors=1)
        raise SoftTimeLimitExceeded()
    monkeypatch.setattr(tasks, "_scan_one_site", slow)
    monkeypatch.setattr(tasks, "_vault", lambda: None)
    out = tasks.scan_site.run("STORE-120")
    assert out == {"site_id": "STORE-120", "scanned": 7, "with_errors": 1, "failed": "time limit after 7 hosts"}
    assert tasks.scan_site.soft_time_limit == 120 * 60 < tasks.scan_site.time_limit
