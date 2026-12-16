"""Step 4: scan -> match -> findings -> fleet alerts, with fake scanners and recorded feed data."""
import httpx
import pytest
from sqlalchemy import select

from app import pipeline
from app.alerts import dispatch
from app.database import (
    AlertStatus, ApprovalStatus, Asset, AssetRole, CveIntel, Finding, FindingStatus, FleetAlert,
)
from app.scanner.auth_readonly import LinuxInventory
from app.threat_intel import osv
from app.threat_intel.feeds import parse_nvd_cve

USN = {
    "id": "USN-9999-1",
    "upstream": ["CVE-2026-1111"],
    "severity": [{"type": "Ubuntu", "score": "high"}],
    "summary": "OpenSSL buffer over-read in TLS handshake.",
    "affected": [{
        "package": {"name": "openssl", "ecosystem": "Ubuntu:22.04:LTS"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.2-0ubuntu1.18"}]}],
    }, {
        "package": {"name": "openssl", "ecosystem": "Ubuntu:24.04:LTS"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.13-0ubuntu3.5"}]}],
    }],
}
UNFIXED_LOW = {
    "id": "UBUNTU-CVE-2026-2222",
    "upstream": ["CVE-2026-2222"],
    "severity": [{"type": "Ubuntu", "score": "low"}],
    "affected": [{"package": {"name": "bash", "ecosystem": "Ubuntu:22.04:LTS"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}],
}
NVD_ITEM = {"cve": {
    "id": "CVE-2026-3333",
    "descriptions": [{"lang": "en", "value": "OpenSSH flaw."}],
    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.1}}]},
    "configurations": [{"nodes": [{"cpeMatch": [{
        "vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
        "versionEndExcluding": "9.8",
    }]}]}],
}}


@pytest.fixture()
def db(session_factory):
    with session_factory() as s:
        yield s


def _server(db, site="HO-01", packages=None, role=AssetRole.HEAD_OFFICE_SERVER, mac="00:11:22:33:44:55"):
    a = Asset(site_id=site, ip_address="10.0.0.5", mac_address=mac, role=role,
              status=ApprovalStatus.APPROVED, criticality=12)
    db.add(a)
    db.flush()
    inv = LinuxInventory("ubuntu-22.04", "deb", {"libssl3": packages or "3.0.2-0ubuntu1.12"},
                         {"openssl": packages or "3.0.2-0ubuntu1.12", "bash": "5.1-6ubuntu1"})
    pipeline.scan_asset(db, a, vault=object(),
                        nmap_runner=lambda *_: {"open_ports": [{"port": 22}], "cpes": ["cpe:/a:openbsd:openssh:8.9p1"]},
                        inventory_runner=lambda *_: inv)
    return a


def _load_feeds(db):
    _, prefixes = osv.ecosystem_prefixes("ubuntu-22.04")
    rows = [r for rec in (USN, UNFIXED_LOW) for r in osv.parse_record(rec, prefixes, "deb")]
    pipeline.store_advisories(db, "osv", pipeline._ecosystem_scope(prefixes), rows)
    pipeline.store_advisories(db, "nvd", pipeline.Advisory.package == "openbsd:openssh",
                              parse_nvd_cve(NVD_ITEM, "openbsd:openssh"))


def test_scan_fills_os_release_and_normalized_cpes(db):
    a = _server(db)
    assert a.os_release == "ubuntu-22.04"           # the original never set os_family
    assert a.cpes == ["cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"]
    assert a.last_scan_error is None


def test_only_matching_release_is_loaded(db):
    _load_feeds(db)
    ecos = {r.ecosystem for r in db.scalars(select(pipeline.Advisory)).all()}
    assert "Ubuntu:24.04:LTS" not in ecos


def test_vulnerable_backport_found_and_cpe_matched(db):
    _load_feeds(db)
    a = _server(db)
    pipeline.evaluate_asset(db, a)
    found = {(f.cve_id, f.package_or_cpe): f for f in db.scalars(select(Finding)).all()}
    assert found[("CVE-2026-1111", "openssl")].fixed_version == "3.0.2-0ubuntu1.18"
    assert ("CVE-2026-3333", "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*") in found
    assert found[("CVE-2026-2222", "bash")].patch_available is False


def test_patched_ubuntu_backport_is_not_flagged(db):
    """The original engine flagged this box because it compared 3.0.2 against upstream 3.0.15."""
    _load_feeds(db)
    a = _server(db, packages="3.0.2-0ubuntu1.18")
    pipeline.evaluate_asset(db, a)
    cves = {f.cve_id for f in db.scalars(select(Finding)).all()}
    assert "CVE-2026-1111" not in cves


def test_finding_resolves_after_patch(db):
    _load_feeds(db)
    a = _server(db)
    pipeline.evaluate_asset(db, a)
    a.source_packages = {**a.source_packages, "openssl": "3.0.2-0ubuntu1.18"}
    pipeline.evaluate_asset(db, a)
    f = db.scalars(select(Finding).where(Finding.cve_id == "CVE-2026-1111")).one()
    assert f.status == FindingStatus.RESOLVED


def test_alerts_group_across_sites_and_skip_low_unfixed(db):
    _load_feeds(db)
    a1 = _server(db, site="STORE-001", mac="00:11:22:33:44:01")
    a2 = _server(db, site="STORE-042", mac="00:11:22:33:44:02")
    for a in (a1, a2):
        pipeline.evaluate_asset(db, a)
    changes = pipeline.rebuild_alerts(db)
    alerts = {a.cve_id: a for a in db.scalars(select(FleetAlert)).all()}
    assert alerts["CVE-2026-1111"].affected_site_ids == ["STORE-001", "STORE-042"]
    assert "CVE-2026-2222" not in alerts            # low priority, no fix, not KEV
    assert {r for _, r in changes} == {"new"}
    # Nothing changed: a rerun must not notify again
    assert pipeline.rebuild_alerts(db) == []


def test_kev_addition_escalates_and_notifies(db):
    _load_feeds(db)
    a = _server(db)
    pipeline.evaluate_asset(db, a)
    pipeline.rebuild_alerts(db)
    db.add(CveIntel(cve_id="CVE-2026-1111", in_kev=True))
    db.flush()
    changes = pipeline.rebuild_alerts(db)
    assert len(changes) == 1
    alert, reason = changes[0]
    assert alert.severity == "CRITICAL" and alert.in_cisa_kev
    assert "CRITICAL" in reason or "KEV" in reason


def test_alert_resolves_when_findings_close(db):
    _load_feeds(db)
    a = _server(db)
    pipeline.evaluate_asset(db, a)
    pipeline.rebuild_alerts(db)
    a.source_packages, a.cpes = {}, []
    pipeline.evaluate_asset(db, a)
    pipeline.rebuild_alerts(db)
    assert all(x.status == AlertStatus.RESOLVED for x in db.scalars(select(FleetAlert)).all())


def test_scan_errors_are_recorded_not_raised(db):
    a = Asset(site_id="HO", ip_address="10.0.0.9", mac_address="00:11:22:33:44:99",
              role=AssetRole.HEAD_OFFICE_SERVER, status=ApprovalStatus.APPROVED)
    db.add(a)
    db.flush()

    def boom(*_):
        raise TimeoutError("host down")

    err = pipeline.scan_asset(db, a, vault=object(), nmap_runner=boom, inventory_runner=boom)
    assert "nmap: host down" in err and "credentialed (ssh): host down" in err


def test_instant_dispatch_checks_status_and_formats_payloads(db, monkeypatch):
    _load_feeds(db)
    pipeline.evaluate_asset(db, _server(db))
    db.add(CveIntel(cve_id="CVE-2026-1111", in_kev=True))
    db.flush()
    changes = pipeline.rebuild_alerts(db)
    seen = []

    def handler(request: httpx.Request):
        seen.append((str(request.url), request.read()))
        return httpx.Response(500 if "slack" in str(request.url) else 202)

    monkeypatch.setattr(dispatch.settings, "teams_webhook_url", "https://teams.example/hook")
    monkeypatch.setattr(dispatch.settings, "slack_webhook_url", "https://slack.example/hook")
    monkeypatch.setattr(dispatch.settings, "pagerduty_routing_key", "rk")
    monkeypatch.setattr(dispatch.time, "sleep", lambda *_: None)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        sent = dispatch.notify_changes(db, changes, client)
    urls = [u for u, _ in seen]
    assert urls.count("https://slack.example/hook") == 2          # failed once, retried once
    assert sent == 2                                                # Teams + PagerDuty succeeded
    teams_body = next(b for u, b in seen if "teams" in u)
    assert b"application/vnd.microsoft.card.adaptive" in teams_body


def test_vendor_severity_floor():
    from app.alerts.engine import calculate_composite_risk_score, vendor_severity
    assert vendor_severity("critical", None) == "critical"
    assert vendor_severity("low", 9.8) == "critical"
    assert vendor_severity(None, 7.5) == "high"
    assert vendor_severity(None, None) is None
    # A brand-new critical issue with no KEV, no EPSS yet, criticality 13
    assert calculate_composite_risk_score(False, 0.0, False, 13, "critical")[1] == "HIGH"
    assert calculate_composite_risk_score(False, 0.0, False, 13, "high")[1] == "MEDIUM"
    assert calculate_composite_risk_score(False, 0.0, False, 13, "medium")[1] == "LOW"
    # A floor never lowers a severity, and only KEV/score reach CRITICAL
    assert calculate_composite_risk_score(True, 0.0, False, 5, "low")[1] == "CRITICAL"
    assert calculate_composite_risk_score(False, 0.0, False, 15, "critical")[1] != "CRITICAL"
    # KEV forces CRITICAL, and the score comes up to the CRITICAL floor with it
    # (real case: Looney Tunables on an internal POS box, 40 + 0.64*30 + 13 = 72)
    assert calculate_composite_risk_score(True, 0.638, False, 13, "high") == (80.0, "CRITICAL")


def test_alert_headline_from_real_feed_text():
    h = pipeline.alert_headline(
        ["openssl"], "Issue summary: Processing a maliciously formatted PKCS12 file may lead OpenSSL to "
                     "crash leading to a potential Denial of Service attack. Impact summary: ...", "CVE-2024-0727")
    assert h.startswith("openssl: Processing a maliciously formatted PKCS12 file") and len(h) <= 125
    assert pipeline.alert_headline(["windows 10 version 22h2 for x64-based systems"],
                                   "Windows NTFS Elevation of Privilege Vulnerability (fixed by KB5131096)",
                                   "CVE-2026-100223") == "Windows NTFS Elevation of Privilege Vulnerability (fixed by KB5131096)"
    assert pipeline.alert_headline(["openbsd:openssh"], "", "CVE-2024-6387") == \
        "openssh: known vulnerability CVE-2024-6387"


def test_fleet_evaluate_with_shared_cache_matches_per_asset(db):
    """evaluate_fleet shares one AdvisoryCache & commits per asset; results must equal
    the one-asset-at-a-time path, including a patched host on the same versions cache."""
    _load_feeds(db)
    hosts = [_server(db, site=f"STORE-00{i}", mac=f"00:11:22:33:44:0{i}") for i in range(1, 4)]
    hosts[2].source_packages = {**hosts[2].source_packages, "openssl": "3.0.2-0ubuntu1.18"}
    commits = []
    open_total = pipeline.evaluate_fleet(db, checkpoint=lambda: commits.append(db.commit()))
    assert len(commits) == 3
    by_host = {h.id: {f.cve_id for f in db.scalars(select(Finding).where(Finding.asset_id == h.id))} for h in hosts}
    assert "CVE-2026-1111" in by_host[hosts[0].id] and "CVE-2026-1111" not in by_host[hosts[2].id]
    assert open_total == sum(len(v) for v in by_host.values())


def test_rescan_refreshes_last_seen_without_rewriting_findings(db):
    _load_feeds(db)
    a = _server(db)
    pipeline.evaluate_asset(db, a)
    f = db.scalars(select(Finding).where(Finding.cve_id == "CVE-2026-1111")).one()
    first = f.last_seen
    pipeline.evaluate_asset(db, a)
    db.expire_all()
    f = db.scalars(select(Finding).where(Finding.cve_id == "CVE-2026-1111")).one()
    assert f.last_seen >= first and f.status == FindingStatus.OPEN


def test_engine_is_built_once_under_concurrent_first_use(monkeypatch):
    """lru_cache doesn't lock: 40 threads hitting a cold worker built 40 pools."""
    import threading
    import time
    from app import database

    database._build_engine.cache_clear()
    built = []
    real = database.create_engine
    monkeypatch.setattr(database, "create_engine", lambda *a, **k: built.append(1) or time.sleep(0.05) or real("sqlite://"))
    barrier = threading.Barrier(16)

    def hit():
        barrier.wait()
        database.get_engine()
    threads = [threading.Thread(target=hit) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    database._build_engine.cache_clear()
    assert len(built) == 1
