from sqlalchemy import select

from app import demo
from app.database import Asset, FleetAlert, Finding, FindingStatus


def test_seed_demo_runs_real_pipeline_and_clears(session_factory):
    with session_factory() as db:
        result = demo.seed(db)
        assert result["assets"] == 20
        alerts = {a.cve_id: a for a in db.scalars(select(FleetAlert)).all()}
        # Real CVEs, so the privacy proxy will let AI remediation run on them
        assert all(c.startswith("CVE-") for c in alerts)
        # Looney Tunables is in CISA KEV, which makes it CRITICAL
        assert alerts["CVE-2023-4911"].severity == "CRITICAL"
        assert alerts["CVE-2023-4911"].in_cisa_kev
        # Ubuntu's unfixed negligible glibc issue is recorded but never alerts
        assert "CVE-2016-20013" not in alerts
        assert db.scalars(select(Finding).where(Finding.cve_id == "CVE-2016-20013")).first()
        # patched store 3 and ho-app-02 have no openssl finding
        patched = {a.id for a in db.scalars(select(Asset).where(Asset.hostname.in_(["boh-003", "ho-app-02"])))}
        assert not db.scalars(select(Finding).where(Finding.asset_id.in_(patched),
                                                    Finding.package_or_cpe == "openssl")).first()
        assert demo.seed(db) == {"skipped": "demo data already present"}

        demo.clear(db)
        assert not db.scalars(select(Asset)).first()
        assert not db.scalars(select(FleetAlert)).first()
        assert not db.scalars(select(Finding).where(Finding.status == FindingStatus.OPEN)).first()
        # Seeding again after a clear works (real KEV/EPSS rows are kept, not re-added)
        assert demo.seed(db)["alerts"] == 10


def test_demo_pending_devices_have_profile(admin):
    from app.database import get_db  # noqa: F401  (client fixture already overrides it)
    from app import demo as d
    with admin.session_factory() as db:
        d.seed(db)
    rows = admin.get("/api/v1/assets", params={"status": "PENDING_APPROVAL"}).json()
    by_host = {r["hostname"]: r for r in rows}
    assert by_host["Stockroom-iPad"]["vendor"] == "Apple, Inc."
    assert by_host["Stockroom-iPad"]["device_class"] == "Apple iPhone or iPad"
    assert by_host["VX820-LANE3"]["device_class"] == "Payment terminal" and by_host["VX820-LANE3"]["vlan_id"] == 20
    assert by_host["signage-front-window"]["device_class"] == "Single-board computer (Raspberry Pi)"


def test_demo_alerts_have_headlines_and_scores_match_tiers(session_factory):
    from app.alerts.engine import TIER_MIN_SCORE
    with session_factory() as db:
        demo.seed(db)
        for a in db.scalars(select(FleetAlert)).all():
            assert a.headline and a.composite_risk_score >= TIER_MIN_SCORE[a.severity]
        # KEV on an internal POS box: 40 + 0.638*30 + 13 = 72, lifted to the CRITICAL floor
        pos = db.scalars(select(FleetAlert).where(FleetAlert.cve_id == "CVE-2023-4911",
                                                  FleetAlert.generic_asset_role == "POS Back-of-House System")).first()
        assert pos.severity == "CRITICAL" and pos.composite_risk_score == 80.0
        assert pos.headline.startswith("glibc: Looney Tunables: buffer overflow in the dynamic loader")
