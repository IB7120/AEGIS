"""Read endpoints behind the dashboard's store page and asset inventory."""
from app import demo


def _seed(admin):
    with admin.session_factory() as db:
        demo.seed(db)


def test_assets_filter_by_site_and_search(admin):
    _seed(admin)
    resp = admin.get("/api/v1/assets", params={"site_id": "DEMO-STORE-001"})
    rows = resp.json()
    assert rows and {r["site_id"] for r in rows} == {"DEMO-STORE-001"}
    assert resp.headers["X-Total-Count"] == str(len(rows))
    assert all("open_findings" in r and "last_seen" in r for r in rows)
    assert any(r["open_findings"] > 0 for r in rows)

    hits = admin.get("/api/v1/assets", params={"q": "ipad"}).json()
    assert [r["hostname"] for r in hits] == ["Stockroom-iPad"]

    routers = admin.get("/api/v1/assets", params={"role": "POS Back-of-House System"}).json()
    assert routers and {r["role"] for r in routers} == {"POS Back-of-House System"}


def test_assets_paging_reports_total(admin):
    _seed(admin)
    every = admin.get("/api/v1/assets").json()
    page = admin.get("/api/v1/assets", params={"limit": 4, "offset": 4})
    assert page.headers["X-Total-Count"] == str(len(every))
    assert [r["id"] for r in page.json()] == [r["id"] for r in every[4:8]]


def test_findings_for_a_site(admin):
    _seed(admin)
    assert admin.get("/api/v1/findings").status_code == 400
    rows = admin.get("/api/v1/findings", params={"site_id": "DEMO-HO"}).json()
    assert rows and {r["site_id"] for r in rows} == {"DEMO-HO"}
    assert {"cve_id", "package", "installed_version", "fixed_version", "hostname", "role"} <= rows[0].keys()
    one = admin.get("/api/v1/findings", params={"asset_id": rows[0]["asset_id"]}).json()
    assert one and {r["asset_id"] for r in one} == {rows[0]["asset_id"]}


def test_sites_report_last_seen(admin):
    _seed(admin)
    sites = admin.get("/api/v1/sites").json()
    assert sites and all(s["last_seen"] for s in sites)


def test_new_endpoints_need_login(client):
    assert client.get("/api/v1/findings", params={"site_id": "x"}).status_code == 401
