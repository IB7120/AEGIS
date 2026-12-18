"""Overwatch cross-checks on the demo data: each rule fires where the demo plants it,
and nowhere else."""
from datetime import datetime, timedelta, timezone

from app import demo
from app.database import Asset
from app.overwatch import rules
from app.overwatch.models import VendorDevice


def _gaps(session_factory, **kw):
    with session_factory() as db:
        demo.seed(db)
        return rules.compute_gaps(db, **kw)


def _by_rule(gaps):
    out = {}
    for g in gaps:
        out.setdefault(g["rule"], []).append(g)
    return out


def test_each_rule_fires_where_planted(session_factory):
    by = _by_rule(_gaps(session_factory))
    assert [g["hostname"] for g in by["no_edr"]] == ["ws-002-2"]
    assert [g["hostname"] for g in by["edr_silent"]] == ["ws-003-1"]
    kev = by["kev_unpatched"]
    assert [g["hostname"] for g in kev] == ["ws-001-1"] and kev[0]["cve_ids"] == ["CVE-2024-38193"]
    assert kev[0]["severity"] == "CRITICAL"
    assert [g["hostname"] for g in by["not_on_network"]] == ["ws-001-old"]
    # one pending device per demo store, plus the Dahua camera plugged into store 2's staff VLAN
    assert len(by["unmanaged"]) == 4
    assert sorted(g["hostname"] for g in by["camera_offline"]) == ["cam-003-stockroom", "mv-002-entrance"]
    assert sorted(g["hostname"] for g in by["camera_wrong_vlan"]) == ["IPC-HDW2431", "cam-001-stockroom"]
    assert set(by) == {"no_edr", "edr_silent", "kev_unpatched", "not_on_network", "unmanaged",
                       "camera_offline", "camera_wrong_vlan"}


def test_gaps_sorted_worst_first_and_site_filter(session_factory):
    gaps = _gaps(session_factory)
    order = [rules.SEVERITY_ORDER[g["severity"]] for g in gaps]
    assert order == sorted(order)
    with session_factory() as db:
        only = rules.compute_gaps(db, site_id="DEMO-STORE-002")
    assert only and all(g["site_id"] == "DEMO-STORE-002" for g in only)


def test_hostname_fallback_when_mac_differs(session_factory):
    with session_factory() as db:
        demo.seed(db)
        # A docked laptop: SentinelOne reports the dock's MAC, the switch sees another
        row = db.query(VendorDevice).filter_by(source="sentinelone", hostname="ws-001-2").one()
        row.mac_address = "00:11:22:33:44:55"
        row.hostname = "WS-001-2.corp.example"
        db.commit()
        assert "ws-001-2" not in [g["hostname"] for g in rules.compute_gaps(db) if g["rule"] == "no_edr"]


def test_patch_not_overdue_or_not_kev_stays_quiet(session_factory):
    with session_factory() as db:
        demo.seed(db)
        row = db.query(VendorDevice).filter_by(source="ninjaone", hostname="ws-001-1").one()
        row.data = {"patches": [{"kb": "5041580", "status": "FAILED",
                                 "since": (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()},
                                {"kb": "5000001", "status": "FAILED", "since": "2026-01-01T00:00:00+00:00"}]}
        db.commit()
        assert not [g for g in rules.compute_gaps(db) if g["rule"] == "kev_unpatched"]


def test_silent_agent_ignored_when_device_also_off_network(session_factory):
    with session_factory() as db:
        demo.seed(db)
        ws = db.query(Asset).filter_by(hostname="ws-003-1").one()
        ws.last_seen = datetime.now(timezone.utc) - timedelta(days=6)
        db.commit()
        assert not [g for g in rules.compute_gaps(db) if g["rule"] == "edr_silent"]


def test_clear_demo_removes_vendor_rows(session_factory):
    with session_factory() as db:
        demo.seed(db)
        demo.clear(db)
        assert db.query(VendorDevice).count() == 0
        assert rules.compute_gaps(db) == []


def test_api_requires_login_and_returns_gaps(admin):
    with admin.session_factory() as db:
        demo.seed(db)
    r = admin.get("/api/v1/overwatch/gaps")
    assert r.status_code == 200 and len(r.json()) == 12
    src = {s["source"]: s for s in admin.get("/api/v1/overwatch/sources").json()}
    assert src["sentinelone"]["devices"] == 10 and src["ninjaone"]["devices"] == 7
    admin.cookies.clear()
    assert admin.get("/api/v1/overwatch/gaps").status_code == 401


def test_seed_demo_backfills_overwatch_on_older_demo(session_factory):
    with session_factory() as db:
        demo.seed(db)
        demo.clear(db)
        demo.seed(db)
        from app.overwatch import demo as ow
        ow.clear(db)
        db.query(Asset).filter(Asset.hostname.like("ws-%")).delete(synchronize_session=False)
        db.commit()
        result = demo.seed(db)
        assert result["overwatch"]["vendor_devices"] == 17
        assert demo.seed(db) == {"skipped": "demo data already present"}


def test_priorities_one_ranked_list_across_sources(admin):
    with admin.session_factory() as db:
        demo.seed(db)
    items = admin.get("/api/v1/overwatch/priorities").json()
    scores = [i["score"] for i in items]
    assert scores == sorted(scores, reverse=True)
    assert [i["rank"] for i in items] == list(range(1, len(items) + 1))
    assert {i["source"] for i in items} >= {"aegis", "crosscheck", "meraki"}
    # the failed KB that fixes a KEV bug leads, then Looney Tunables (KEV) as ONE row
    assert items[0]["rule"] == "kev_unpatched" and items[0]["kev"]
    looney = [i for i in items if i["cve_ids"] == ["CVE-2023-4911"]]
    assert len(looney) == 1 and looney[0]["kev"] and len(looney[0]["site_ids"]) == 3
    assert len(looney[0]["roles"]) == 2
    # a stale NinjaOne record ranks below every KEV item
    ghost = next(i for i in items if i.get("rule") == "not_on_network")
    assert all(i["rank"] < ghost["rank"] for i in items if i["kev"])


def test_priorities_attach_news_and_filter_by_site(admin):
    from datetime import datetime, timezone
    from app.news.models import NewsItem
    with admin.session_factory() as db:
        demo.seed(db)
        db.add(NewsItem(source="test", guid="g1", title="Looney Tunables exploited again",
                        url="https://example.com/a", cve_ids=["CVE-2023-4911"],
                        published_at=datetime.now(timezone.utc)))
        db.commit()
    items = admin.get("/api/v1/overwatch/priorities").json()
    looney = next(i for i in items if i["cve_ids"] == ["CVE-2023-4911"])
    assert looney["news"][0]["url"] == "https://example.com/a"
    only = admin.get("/api/v1/overwatch/priorities", params={"site_id": "DEMO-STORE-003"}).json()
    assert only and all("DEMO-STORE-003" in i["site_ids"] for i in only)
