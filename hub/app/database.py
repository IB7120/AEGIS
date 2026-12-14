import enum
from datetime import datetime, timezone
from sqlalchemy import (
    Boolean, Column, DateTime, Enum, Float, ForeignKey, Integer, JSON, String, Text, create_engine
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker

Base = declarative_base()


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

    id = Column(Integer, primary_key=True)
    site_id = Column(String(64), index=True, nullable=False)
    ip_address = Column(String(45), index=True, nullable=False)
    mac_address = Column(String(17), unique=True, index=True, nullable=False)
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
    last_seen = Column(DateTime, default=lambda: datetime.now(timezone.utc))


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
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
