from sqlalchemy import select

from app import demo
from app.database import Asset, FleetAlert, Finding, FindingStatus


def test_seed_demo_runs_real_pipeline_and_clears(session_factory):
    with session_factory() as db:
        result = demo.seed(db)
        assert result["assets"] == 11
        alerts = {a.cve_id: a for a in db.scalars(select(FleetAlert)).all()}
        # KEV + internet-exposed head office server pushes 0001 to CRITICAL
        assert alerts["DEMO-2026-0001"].severity == "CRITICAL"
        assert alerts["DEMO-2026-0001"].in_cisa_kev
        # unfixed low-priority glibc issue is recorded but never alerts; the critical one does
        assert "DEMO-2026-0004" not in alerts
        assert "DEMO-2026-0005" in alerts and not alerts["DEMO-2026-0005"].patch_available
        assert db.scalars(select(Finding).where(Finding.cve_id == "DEMO-2026-0004")).first()
        # patched store 3 and ho-app-02 have no openssl finding
        patched = {a.id for a in db.scalars(select(Asset).where(Asset.hostname.in_(["boh-003", "ho-app-02"])))}
        assert not db.scalars(select(Finding).where(Finding.asset_id.in_(patched),
                                                    Finding.package_or_cpe == "openssl")).first()
        assert demo.seed(db) == {"skipped": "demo data already present"}

        demo.clear(db)
        assert not db.scalars(select(Asset)).first()
        assert not db.scalars(select(FleetAlert)).first()
        assert not db.scalars(select(Finding).where(Finding.status == FindingStatus.OPEN)).first()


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
        glibc = db.scalars(select(FleetAlert).where(FleetAlert.cve_id == "DEMO-2026-0005")).first()
        assert glibc.severity == "HIGH" and glibc.composite_risk_score == 60.0
        assert glibc.headline == "glibc: Unfixed critical issue in the dynamic loader (alerts even without a fix)"
