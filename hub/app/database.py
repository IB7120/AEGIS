import enum
from datetime import datetime, timezone
from functools import lru_cache
from typing import Iterator

from sqlalchemy import (
    Boolean, Column, DateTime, Enum, Float, Integer, JSON, String, Text, UniqueConstraint, create_engine
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

Base = declarative_base()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ApprovalStatus(str, enum.Enum):
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    BYOD_PASSIVE_ONLY = "BYOD_PASSIVE_ONLY"
    PASSIVE_ONLY = "PASSIVE_ONLY"
    BLOCKED_EXCLUDED = "BLOCKED_EXCLUDED"


class AssetRole(str, enum.Enum):
    HEAD_OFFICE_SERVER = "Head Office Server"
    STORE_ROUTER = "Store Router"
    POS_BOH = "POS Back-of-House System"
    WORKSTATION = "Retail Workstation"
    PRINTER = "Network Printer"
    BYOD_MOBILE = "BYOD Mobile/Laptop"
    UNKNOWN = "Unclassified Device"


class AlertStatus(str, enum.Enum):
    NEW = "NEW"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    SNOOZED = "SNOOZED"
    RESOLVED = "RESOLVED"


class Asset(Base):
    __tablename__ = "assets"
    # One row per device per store. A MAC can legitimately appear at two sites
    # (a laptop that moves between stores), so uniqueness is per site.
    __table_args__ = (UniqueConstraint("site_id", "mac_address", name="uq_asset_site_mac"),)

    id = Column(Integer, primary_key=True)
    site_id = Column(String(64), index=True, nullable=False)
    ip_address = Column(String(45), index=True, nullable=False)
    mac_address = Column(String(17), index=True, nullable=False)
    hostname = Column(String(255), nullable=True)
    vlan_id = Column(Integer, nullable=True)
    dhcp_fingerprint = Column(String(255), nullable=True)
    os_family = Column(String(128), default="Unknown")
    role = Column(Enum(AssetRole), default=AssetRole.UNKNOWN)
    status = Column(Enum(ApprovalStatus), default=ApprovalStatus.PENDING_APPROVAL, nullable=False)
    is_wired = Column(Boolean, default=True)
    internet_exposed = Column(Boolean, default=False)
    criticality = Column(Integer, default=5)  # 1 (Low) to 15 (Critical)
    cpes = Column(JSON, default=list)
    installed_packages = Column(JSON, default=dict)
    auth_scan_eligible = Column(Boolean, default=False)
    auth_exception_reason = Column(Text, nullable=True)
    mdns_services = Column(JSON, default=list)
    first_seen = Column(DateTime(timezone=True), default=_utcnow)
    last_seen = Column(DateTime(timezone=True), default=_utcnow)


class FleetAlert(Base):
    __tablename__ = "fleet_alerts"

    id = Column(Integer, primary_key=True)
    dedup_key = Column(String(255), unique=True, index=True, nullable=False)
    cve_id = Column(String(32), index=True, nullable=True)
    title = Column(String(255), nullable=False)
    generic_asset_role = Column(String(128), nullable=False)
    affected_site_ids = Column(JSON, default=list)
    affected_asset_ids = Column(JSON, default=list)
    composite_risk_score = Column(Float, default=0.0)
    severity = Column(String(16), nullable=False)  # CRITICAL, HIGH, MEDIUM, LOW
    in_cisa_kev = Column(Boolean, default=False)
    epss_score = Column(Float, default=0.0)
    status = Column(Enum(AlertStatus), default=AlertStatus.NEW, nullable=False)
    remediation_payload = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow)
    updated_at = Column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class AgentToken(Base):
    """One bearer token per store agent. Only the SHA-256 hash is stored."""
    __tablename__ = "agent_tokens"

    id = Column(Integer, primary_key=True)
    site_id = Column(String(64), index=True, nullable=False)
    token_sha256 = Column(String(64), unique=True, nullable=False)
    revoked = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow)
    last_used_at = Column(DateTime(timezone=True), nullable=True)


class AdminUser(Base):
    """Dashboard login. Passwords are stored as scrypt hashes, never plaintext."""
    __tablename__ = "admin_users"

    id = Column(Integer, primary_key=True)
    username = Column(String(64), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow)


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    """Built on first use so importing the models never needs DATABASE_URL."""
    from app.config import settings

    return create_engine(settings.database_url, pool_pre_ping=True)


@lru_cache(maxsize=1)
def get_sessionmaker() -> sessionmaker:
    return sessionmaker(bind=get_engine(), expire_on_commit=False)


def get_db() -> Iterator[Session]:
    """FastAPI dependency: one session per request, committed on success."""
    db = get_sessionmaker()()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
