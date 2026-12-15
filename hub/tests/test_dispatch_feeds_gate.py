"""Alert delivery, threat-feed fetchers & the active-scan gate, all on fake transports."""
import io
import json
import zipfile
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.alerts import dispatch
from app.database import AlertStatus, ApprovalStatus, Asset, FleetAlert
from app.scanner import active_nmap
from app.threat_intel import feeds, osv
from test_pipeline import NVD_ITEM, USN


def _alert(**kw):
    base = dict(dedup_key="CVE-2026-1111::Head Office Server", cve_id="CVE-2026-1111",
                generic_asset_role="Head Office Server", title="CVE-2026-1111 affecting 2 servers",
                severity="CRITICAL", composite_risk_score=91.0, in_cisa_kev=True, patch_available=True,
                affected_site_ids=["HO"], status=AlertStatus.NEW)
    base.update(kw)
    return FleetAlert(**base)


class Recorder:
    def __init__(self, status=200):
        self.calls, self.status = [], status

    def __call__(self, request):
        self.calls.append((str(request.url), json.loads(request.read() or b"{}")))
        return httpx.Response(self.status(len(self.calls)) if callable(self.status) else self.status)


@pytest.fixture()
def channels(monkeypatch):
    monkeypatch.setattr(dispatch.settings, "teams_webhook_url", "https://teams.test/hook")
    monkeypatch.setattr(dispatch.settings, "slack_webhook_url", "https://slack.test/hook")
    monkeypatch.setattr(dispatch.settings, "pagerduty_routing_key", "pd-key")
    monkeypatch.setattr(dispatch.time, "sleep", lambda s: None)


def test_instant_alert_reaches_teams_slack_and_pagerduty(channels):
    rec = Recorder()
    with httpx.Client(transport=httpx.MockTransport(rec)) as client:
        sent = dispatch.send_instant(client, [(_alert(), "new")])
    assert sent == 3
    urls = [u for u, _ in rec.calls]
    assert urls == ["https://teams.test/hook", "https://slack.test/hook", dispatch.PAGERDUTY_URL]
    card = rec.calls[0][1]["attachments"][0]
    assert card["contentType"] == "application/vnd.microsoft.card.adaptive"
    pd = rec.calls[2][1]
    assert pd["dedup_key"] == "aegis:CVE-2026-1111::Head Office Server"
    assert pd["payload"]["severity"] == "critical" and "CISA KEV" in pd["payload"]["summary"]


def test_failed_webhook_retries_once_then_reports_failure(channels, monkeypatch):
    monkeypatch.setattr(dispatch.settings, "slack_webhook_url", "")
    monkeypatch.setattr(dispatch.settings, "pagerduty_routing_key", "")
    rec = Recorder(status=lambda n: 500 if n == 1 else 200)
    with httpx.Client(transport=httpx.MockTransport(rec)) as client:
        assert dispatch.send_instant(client, [(_alert(), "new")]) == 1
    assert len(rec.calls) == 2
    always_down = Recorder(status=503)
    with httpx.Client(transport=httpx.MockTransport(always_down)) as client:
        assert dispatch.send_instant(client, [(_alert(), "new")]) == 0
    assert len(always_down.calls) == 2


def test_only_instant_tier_is_pushed_and_stamped(channels, session_factory):
    rec = Recorder()
    critical, medium = _alert(), _alert(dedup_key="x", severity="MEDIUM", in_cisa_kev=False)
    with session_factory() as db, httpx.Client(transport=httpx.MockTransport(rec)) as client:
        dispatch.notify_changes(db, [(critical, "new"), (medium, "new")], client)
    assert critical.last_notified_at is not None and medium.last_notified_at is None
    assert all("MEDIUM" not in json.dumps(body) for _, body in rec.calls)


def test_rogue_device_goes_to_chat_not_pagerduty(channels):
    rec = Recorder()
    with httpx.Client(transport=httpx.MockTransport(rec)) as client:
        assert dispatch.notify_rogue_device(client, "STORE-009", "10.9.20.77", "00:1B:21:AA:BB:CC") == 2
    assert dispatch.PAGERDUTY_URL not in [u for u, _ in rec.calls]


def test_daily_digest_email(session_factory, monkeypatch):
    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            sent["host"] = (host, port)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self):
            sent["tls"] = True

        def login(self, user, pw):
            sent["login"] = user

        def send_message(self, msg):
            sent["msg"] = msg

    monkeypatch.setattr(dispatch.smtplib, "SMTP", FakeSMTP)
    with session_factory() as db:
        assert dispatch.send_digest(db) == 0          # SMTP not configured: skip quietly
        monkeypatch.setattr(dispatch.settings, "smtp_host", "mail.test")
        monkeypatch.setattr(dispatch.settings, "smtp_recipients", ["secops@retail.test"])
        monkeypatch.setattr(dispatch.settings, "smtp_username", "aegis")
        db.add(_alert(created_at=datetime.now(timezone.utc)))
        db.add(_alert(dedup_key="old", severity="LOW", in_cisa_kev=False,
                      created_at=datetime.now(timezone.utc) - timedelta(days=3)))
        db.add(_alert(dedup_key="closed", status=AlertStatus.RESOLVED))
        db.commit()
        assert dispatch.send_digest(db) == 1
    body = sent["msg"].get_content()
    assert sent["tls"] and sent["login"] == "aegis" and sent["msg"]["To"] == "secops@retail.test"
    assert body.startswith("AEGIS daily digest: 2 open fleet alerts, 1 new in the last 24 hours.")


def test_kev_falls_back_to_github_mirror_then_fails_loudly():
    def handler(request):
        if str(request.url) == feeds.CISA_KEV_URL:
            return httpx.Response(403)
        return httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2026-1111", "dateAdded": "2026-12-01"}]})
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert feeds.fetch_cisa_kev(client) == {"CVE-2026-1111": "2026-12-01"}
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500))) as client:
        with pytest.raises(RuntimeError, match="both sources"):
            feeds.fetch_cisa_kev(client)


def test_epss_is_fetched_in_batches_of_100():
    asked = []

    def handler(request):
        ids = request.url.params["cve"].split(",")
        asked.append(len(ids))
        return httpx.Response(200, json={"data": [{"cve": c, "epss": "0.5"} for c in ids]})
    ids = [f"CVE-2026-{i:05d}" for i in range(250)]
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        scores = feeds.fetch_first_epss(client, ids + ids[:10])
    assert asked == [100, 100, 50] and len(scores) == 250 and scores[ids[0]] == 0.5


def test_nvd_pages_until_total_results(monkeypatch):
    monkeypatch.setattr(feeds, "_NVD_DELAY_SEC", 0)
    starts = []

    def handler(request):
        start = int(request.url.params["startIndex"])
        starts.append(start)
        return httpx.Response(200, json={"resultsPerPage": 1, "totalResults": 3, "vulnerabilities": [NVD_ITEM]})
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        rows = feeds.fetch_nvd_for_cpe(client, "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*")
    assert starts == [0, 1, 2] and len(rows) == 3
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert feeds.fetch_nvd_for_cpe(client, "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*") == []


def test_osv_zip_download_parses_and_skips_broken_records():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("USN-9999-1.json", json.dumps(USN))
        zf.writestr("broken.json", "{not json")
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=buf.getvalue()))) as client:
        rows = list(osv.download_and_parse("Ubuntu", ["Ubuntu:22.04:LTS"], "deb", client))
    assert [(r["package"], r["fixed"]) for r in rows] == [("openssl", "3.0.2-0ubuntu1.18")]


# --- Active scan gate ---------------------------------------------------------

def _asset(**kw):
    base = dict(site_id="STORE-001", ip_address="10.1.20.5", mac_address="00:11:22:33:44:55",
                status=ApprovalStatus.APPROVED, vlan_id=20)
    base.update(kw)
    return Asset(**base)


@pytest.mark.parametrize("status", [s for s in ApprovalStatus if s != ApprovalStatus.APPROVED])
def test_gate_blocks_every_status_except_approved(status, monkeypatch):
    monkeypatch.setattr(active_nmap.nmap, "PortScanner", lambda: pytest.fail("nmap must not start"))
    with pytest.raises(active_nmap.GatekeeperViolationError):
        active_nmap.run_gated_active_scan(_asset(status=status), [], [])


def test_gate_blocks_excluded_ips_and_sensitive_vlans(monkeypatch):
    monkeypatch.setattr(active_nmap.nmap, "PortScanner", lambda: pytest.fail("nmap must not start"))
    with pytest.raises(active_nmap.GatekeeperViolationError, match="EXCLUDED_IPS"):
        active_nmap.run_gated_active_scan(_asset(ip_address="10.99.4.4"), ["10.99.0.0/16"], [])
    with pytest.raises(active_nmap.GatekeeperViolationError, match="SENSITIVE_VLANS"):
        active_nmap.run_gated_active_scan(_asset(vlan_id=150), [], [99, 150])


def test_nmap_arguments_are_polite_and_never_touch_print_ports():
    args = active_nmap.build_safe_nmap_arguments()
    assert "-T2" in args and "--max-rate 20" in args and "--exclude-ports 515,631,9100" in args
    assert "--script" not in args and "-sC" not in args and "-A" not in args.split()


def test_scan_result_drops_print_ports_and_keeps_open_services(monkeypatch):
    class FakeScanner:
        def scan(self, hosts, arguments):
            self.args = arguments

        def all_hosts(self):
            return ["10.1.20.5"]

        def __getitem__(self, ip):
            class Host(dict):
                def all_protocols(self):
                    return ["tcp"]
            return Host(tcp={
                22: {"state": "open", "name": "ssh", "product": "OpenSSH", "version": "8.9p1",
                     "cpe": "cpe:/a:openbsd:openssh:8.9p1"},
                9100: {"state": "open", "name": "jetdirect"},
                443: {"state": "filtered", "name": "https"},
            })
    monkeypatch.setattr(active_nmap.nmap, "PortScanner", FakeScanner)
    out = active_nmap.run_gated_active_scan(_asset(), [], [])
    assert [p["port"] for p in out["open_ports"]] == [22]
    assert out["cpes"] == ["cpe:/a:openbsd:openssh:8.9p1"]
