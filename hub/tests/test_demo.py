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
