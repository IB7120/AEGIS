from typing import Optional

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.auth import require_admin
from app.database import AdminUser, get_db
from app.overwatch.priorities import ranked
from app.overwatch.rules import compute_gaps, source_health

router = APIRouter(prefix="/api/v1/overwatch")


@router.get("/gaps")
def gaps(site_id: Optional[str] = None, _admin: AdminUser = Depends(require_admin), db: Session = Depends(get_db)):
    """Every open cross-check gap, worst first."""
    return compute_gaps(db, site_id=site_id)


@router.get("/sources")
def sources(_admin: AdminUser = Depends(require_admin), db: Session = Depends(get_db)):
    """Per vendor console: how many devices AEGIS holds and when it last read them."""
    return source_health(db)


@router.get("/priorities")
def priorities(site_id: Optional[str] = None, _admin: AdminUser = Depends(require_admin), db: Session = Depends(get_db)):
    """Everything worth fixing across the fleet, one list, most urgent first."""
    return ranked(db, site_id=site_id)
