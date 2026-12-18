import enum
import hashlib
import json
import logging
from datetime import datetime, timezone
import threading
from functools import lru_cache
from typing import Iterator, Optional

from sqlalchemy import (
    Boolean, Column, DateTime, Enum, Float, Integer, JSON, String, Text, UniqueConstraint, create_engine,
    select, text,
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
    CAMERA = "Security Camera"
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
    # Filled by the scan pipeline
    os_release = Column(String(64), nullable=True)        # e.g. "ubuntu-22.04", "debian-12", "rhel-9"
    package_scheme = Column(String(8), nullable=True)     # "deb" or "rpm"
    source_packages = Column(JSON, default=dict)          # deb source package -> source version
    open_ports = Column(JSON, default=list)
    last_scan_at = Column(DateTime(timezone=True), nullable=True)
    last_scan_error = Column(Text, nullable=True)
    # CPEs that only came from an nmap service banner. Anyone who takes over the asset's IP
    # controls the banner, so these never justify an automatic quarantine on their own.
    banner_cpes = Column(JSON, default=list)
    # IP moves on approved assets wait for confirmation (see main._merge_ip)
    ip_seen_at = Column(DateTime(timezone=True), nullable=True)        # current IP last reported
    pending_ip = Column(String(45), nullable=True)                     # new IP waiting to be confirmed
    pending_ip_since = Column(DateTime(timezone=True), nullable=True)
    ip_changed_at = Column(DateTime(timezone=True), nullable=True)     # last confirmed move
    ip_conflict_at = Column(DateTime(timezone=True), nullable=True)    # MAC seen at two IPs at once
    # Health from the vendor console (Meraki: online, offline, alerting, dormant). None for
    # devices no console reports on; their health is how recently a store agent saw them.
    device_status = Column(String(16), nullable=True)
    device_status_at = Column(DateTime(timezone=True), nullable=True)
    first_seen = Column(DateTime(timezone=True), default=_utcnow)
    last_seen = Column(DateTime(timezone=True), default=_utcnow)


class FleetAlert(Base):
    __tablename__ = "fleet_alerts"

    id = Column(Integer, primary_key=True)
    dedup_key = Column(String(255), unique=True, index=True, nullable=False)
    cve_id = Column(String(32), index=True, nullable=True)
    title = Column(String(255), nullable=False)
    headline = Column(String(255), nullable=True)   # "openssl: TLS handshake memory corruption"
    packages = Column(JSON, default=list)           # affected packages, products or Windows versions
    generic_asset_role = Column(String(128), nullable=False)
    affected_site_ids = Column(JSON, default=list)
    affected_asset_ids = Column(JSON, default=list)
    composite_risk_score = Column(Float, default=0.0)
    severity = Column(String(16), nullable=False)  # CRITICAL, HIGH, MEDIUM, LOW
    in_cisa_kev = Column(Boolean, default=False)
    epss_score = Column(Float, default=0.0)
    status = Column(Enum(AlertStatus), default=AlertStatus.NEW, nullable=False)
    patch_available = Column(Boolean, default=True)
    remediation_payload = Column(JSON, nullable=True)
    last_notified_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow)
    updated_at = Column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class Advisory(Base):
    """One affected package (or CPE product) from one advisory, with its fix version.

    source: "osv" for distro advisories (Ubuntu USN, Debian DSA/DLA, Red Hat RHSA),
    "nvd" for upstream CPE ranges. Matching is done locally and deterministically.
    """
    __tablename__ = "advisories"
    __table_args__ = (
        UniqueConstraint("advisory_id", "ecosystem", "package", "range_index", name="uq_advisory_pkg"),
    )

    id = Column(Integer, primary_key=True)
    source = Column(String(8), index=True, nullable=False)
    advisory_id = Column(String(64), index=True, nullable=False)
    cve_ids = Column(JSON, default=list)
    ecosystem = Column(String(96), index=True, nullable=False)   # "Ubuntu:22.04:LTS", "Debian:12", "cpe"
    package = Column(String(255), index=True, nullable=False)    # source package, rpm name, or "vendor:product"
    range_index = Column(Integer, default=0, nullable=False)
    scheme = Column(String(8), nullable=False)                    # deb, rpm, generic
    introduced = Column(String(128), nullable=True)
    introduced_inclusive = Column(Boolean, default=True)
    fixed = Column(String(128), nullable=True)                    # exclusive upper bound; None = no fix yet
    last_affected = Column(String(128), nullable=True)           # inclusive upper bound (NVD versionEndIncluding)
    versions = Column(JSON, default=list)                         # explicit affected versions, if listed
    summary = Column(Text, default="")
    cvss_score = Column(Float, nullable=True)
    distro_priority = Column(String(16), nullable=True)           # Ubuntu: negligible/low/medium/high/critical
    updated_at = Column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class CveIntel(Base):
    """Per-CVE exploitation data: CISA KEV membership and FIRST EPSS probability."""
    __tablename__ = "cve_intel"

    cve_id = Column(String(32), primary_key=True)
    in_kev = Column(Boolean, default=False, nullable=False)
    kev_date_added = Column(String(16), nullable=True)
    epss = Column(Float, default=0.0, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class FindingStatus(str, enum.Enum):
    OPEN = "OPEN"
    RESOLVED = "RESOLVED"


class Finding(Base):
    """A verified vulnerability on one asset. Resolved automatically when a rescan no longer matches."""
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("asset_id", "cve_id", "package_or_cpe", name="uq_finding"),)

    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, index=True, nullable=False)
    cve_id = Column(String(32), index=True, nullable=False)
    advisory_id = Column(String(64), nullable=True)
    package_or_cpe = Column(String(255), nullable=False)
    installed_version = Column(String(128), nullable=False)
    fixed_version = Column(String(128), nullable=True)
    patch_available = Column(Boolean, default=True)
    distro_priority = Column(String(16), nullable=True)
    cvss_score = Column(Float, nullable=True)
    status = Column(Enum(FindingStatus), default=FindingStatus.OPEN, nullable=False)
    first_seen = Column(DateTime(timezone=True), default=_utcnow)
    last_seen = Column(DateTime(timezone=True), default=_utcnow)
    resolved_at = Column(DateTime(timezone=True), nullable=True)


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
    # viewer: read only. analyst: approve devices, set alert status, ask for quarantine.
    # admin: also approve/release quarantine and read the audit log.
    role = Column(String(16), default="admin", server_default="admin", nullable=False)
    # TOTP second factor, encrypted with a key derived from SECRET_KEY; NULL = not enrolled
    totp_secret = Column(String(255), nullable=True)
    totp_last_counter = Column(Integer, nullable=True)   # stops a code being used twice


class AdminSession(Base):
    """A dashboard login. The cookie holds a random token; only its SHA-256 is stored here,
    so logout, password changes & disabling a user end the session for real."""
    __tablename__ = "admin_sessions"

    id = Column(Integer, primary_key=True)
    token_sha256 = Column(String(64), unique=True, index=True, nullable=False)
    username = Column(String(64), index=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
    last_seen_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    client_ip = Column(String(45), nullable=True)
    user_agent = Column(String(255), nullable=True)


_engine_lock = threading.Lock()


@lru_cache(maxsize=1)
def _build_engine() -> Engine:
    from app.config import settings

    if settings.database_url.startswith("sqlite"):
        return create_engine(settings.database_url, pool_pre_ping=True)
    # Every API worker and every Celery process gets its own pool. With the defaults
    # (4 API workers + 4 Celery processes + beat) at 5 + 5 each, the hub needs at most
    # 90 connections, under Postgres's default limit of 100. SQLAlchemy's own default
    # (5 + 10) needed 135 and failed with "too many clients" at 125 stores.
    return create_engine(settings.database_url, pool_pre_ping=True,
                         pool_size=settings.db_pool_size, max_overflow=settings.db_max_overflow,
                         pool_timeout=settings.db_pool_timeout)


def get_engine() -> Engine:
    """Built on first use so importing the models never needs DATABASE_URL.

    lru_cache alone isn't enough: it doesn't lock, so the first burst of requests
    after a worker starts (40 threadpool threads at once) each built a separate
    engine & pool. One worker held 44 Postgres connections in the 125-store load test.
    """
    with _engine_lock:
        return _build_engine()


_sessionmaker: Optional[sessionmaker] = None


def get_sessionmaker() -> sessionmaker:
    global _sessionmaker
    if _sessionmaker is None:
        with _engine_lock:
            if _sessionmaker is None:
                _sessionmaker = sessionmaker(bind=_build_engine(), expire_on_commit=False)
    return _sessionmaker


class AuditEvent(Base):
    """Who did what, and when. Written for logins, approvals, alert status changes,
    agent token changes and compliance exports. Rows are never updated."""
    __tablename__ = "audit_events"

    id = Column(Integer, primary_key=True)
    at = Column(DateTime(timezone=True), default=_utcnow, index=True, nullable=False)
    actor = Column(String(64), index=True, nullable=False)       # admin username, "cli", or the attempted username
    action = Column(String(48), index=True, nullable=False)      # e.g. login_failed, assets_approved
    target = Column(String(255), nullable=True)
    client_ip = Column(String(45), nullable=True)
    detail = Column(JSON, default=dict)
    # Hash chain: row_hash = SHA-256(prev_hash + this row's content). Editing or deleting any
    # row breaks every hash after it; `python -m app.manage verify-audit` finds the break.
    prev_hash = Column(String(64), nullable=True)
    row_hash = Column(String(64), nullable=True, index=True)


GENESIS_HASH = "0" * 64
_audit_log = logging.getLogger("aegis.audit")
_audit_log.setLevel(logging.INFO)
_syslog_ready = False


def _audit_syslog() -> None:
    global _syslog_ready
    if _syslog_ready:
        return
    _syslog_ready = True
    from app.config import settings
    if not settings.audit_syslog_host:
        return
    import socket
    from logging.handlers import SysLogHandler
    try:
        handler = SysLogHandler(address=(settings.audit_syslog_host, settings.audit_syslog_port),
                                facility=SysLogHandler.LOG_AUTH,
                                socktype=socket.SOCK_STREAM if settings.audit_syslog_protocol == "tcp"
                                else socket.SOCK_DGRAM)
        handler.setFormatter(logging.Formatter("aegis-audit: %(message)s"))
        _audit_log.addHandler(handler)
    except OSError as exc:
        logging.getLogger("dcc").error("Audit syslog %s unreachable: %s", settings.audit_syslog_host, exc)


def audit_row_hash(prev_hash: str, at: datetime, actor: str, action: str, target: Optional[str],
                   client_ip: Optional[str], detail: Optional[dict]) -> str:
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    body = json.dumps([at.astimezone(timezone.utc).isoformat(timespec="microseconds"), actor, action,
                       target, client_ip, detail or {}], sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev_hash + body).encode()).hexdigest()


def audit(db: Session, actor: str, action: str, target: Optional[str] = None,
          client_ip: Optional[str] = None, **detail) -> None:
    """Append one event to the hash-chained audit log (and to syslog when AUDIT_SYSLOG_HOST is set).

    On Postgres a transaction-scoped advisory lock makes writers take turns, so every row
    chains onto the one committed before it even with 4 API workers & the Celery workers."""
    detail = json.loads(json.dumps(detail, default=str))     # what's hashed is what's stored
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(7311)"))
    db.flush()
    prev = db.scalar(select(AuditEvent.row_hash).order_by(AuditEvent.id.desc()).limit(1)) or GENESIS_HASH
    at = _utcnow()
    row_hash = audit_row_hash(prev, at, actor, action, target, client_ip, detail)
    db.add(AuditEvent(at=at, actor=actor, action=action, target=target, client_ip=client_ip, detail=detail,
                      prev_hash=prev, row_hash=row_hash))
    db.flush()
    _audit_syslog()
    _audit_log.info(json.dumps({"at": at.isoformat(), "actor": actor, "action": action, "target": target,
                                "client_ip": client_ip, "detail": detail, "hash": row_hash}, default=str))


def verify_audit_chain(db: Session) -> tuple[int, Optional[int]]:
    """Walks the log in id order. Returns (rows checked, id of the first bad row or None)."""
    prev, n = GENESIS_HASH, 0
    for row in db.scalars(select(AuditEvent).order_by(AuditEvent.id)).yield_per(1000):
        n += 1
        if row.prev_hash != prev or row.row_hash != audit_row_hash(
                prev, row.at, row.actor, row.action, row.target, row.client_ip, row.detail):
            return n, row.id
        prev = row.row_hash
    return n, None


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


# --- Cisco Meraki ------------------------------------------------------------

class MerakiNetwork(Base):
    """A Meraki network and the AEGIS site it belongs to. Filled by the Meraki sync;
    quarantine needs the network ID to change a client's policy."""
    __tablename__ = "meraki_networks"

    network_id = Column(String(64), primary_key=True)
    org_id = Column(String(64), nullable=False)
    name = Column(String(255), nullable=False)
    site_id = Column(String(64), index=True, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class QuarantineStatus(str, enum.Enum):
    PENDING = "PENDING"        # proposed, waiting for an admin
    APPLIED = "APPLIED"        # Meraki accepted the policy change
    FAILED = "FAILED"          # approved, but the Meraki call failed
    REJECTED = "REJECTED"      # an admin said no
    RELEASED = "RELEASED"      # was applied, policy set back to Normal
    DRY_RUN = "DRY_RUN"        # automatic mode in dry-run: would have been blocked, nothing sent


class QuarantineRequest(Base):
    """Cutting a device off the network. Nothing is sent to Meraki until an admin
    approves the request in the dashboard."""
    __tablename__ = "quarantine_requests"

    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, index=True, nullable=False)
    site_id = Column(String(64), index=True, nullable=False)
    mac_address = Column(String(17), nullable=False)
    reason = Column(Text, nullable=False)
    cve_ids = Column(JSON, default=list)
    status = Column(Enum(QuarantineStatus), default=QuarantineStatus.PENDING, nullable=False, index=True)
    requested_by = Column(String(64), nullable=False)    # admin username, or "aegis" when the pipeline proposed it
    requested_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
    decided_by = Column(String(64), nullable=True)
    decided_at = Column(DateTime(timezone=True), nullable=True)
    network_id = Column(String(64), nullable=True)
    policy = Column(String(64), nullable=True)           # "Blocked" or "Group policy <id>"
    result = Column(Text, nullable=True)                  # Meraki's answer, or why nothing was sent
    trigger = Column(String(16), nullable=True)           # manual, kev, rogue (None = before automatic mode)


class VlanChange(Base):
    """Moving a wired device to another VLAN by changing its Meraki switch port.

    Same rule as quarantine: nothing is sent to Meraki until a full admin approves. The port
    and the VLAN it had are recorded on approval so the change can be put back exactly.
    Status is a plain string (PENDING, APPLIED, FAILED, REJECTED, REVERTED) so a new state
    never needs a Postgres enum migration."""
    __tablename__ = "vlan_changes"

    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, index=True, nullable=False)
    site_id = Column(String(64), index=True, nullable=False)
    mac_address = Column(String(17), nullable=False)
    to_vlan = Column(Integer, nullable=False)
    to_label = Column(String(64), nullable=True)          # profile name, e.g. "Cameras"
    from_vlan = Column(Integer, nullable=True)             # the port's VLAN before the change
    reason = Column(Text, nullable=False)
    status = Column(String(16), default="PENDING", nullable=False, index=True)
    requested_by = Column(String(64), nullable=False)
    requested_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
    decided_by = Column(String(64), nullable=True)
    decided_at = Column(DateTime(timezone=True), nullable=True)
    network_id = Column(String(64), nullable=True)
    switch_serial = Column(String(32), nullable=True)
    switch_name = Column(String(255), nullable=True)
    port_id = Column(String(16), nullable=True)
    result = Column(Text, nullable=True)


# --- Attack watch ------------------------------------------------------------

class SecurityEvent(Base):
    """Someone attacking AEGIS or a store network, as AEGIS itself saw it.

    One row per (site, kind, source) so a scanner that sends 5,000 requests updates one row
    instead of writing 5,000. kind:
      hub_probe      - a client guessing paths, fuzzing or forging tokens against the hub
      honeytoken     - a client used the bait credentials served at /.env
      stolen_password - right password, wrong TOTP code, several times
      lan_sweep      - a store device ARP-swept its subnet (a port or host scan)
    site_id is "HUB" for events against the hub itself."""
    __tablename__ = "security_events"
    __table_args__ = (UniqueConstraint("site_id", "kind", "source_key", name="uq_security_event_source"),)

    id = Column(Integer, primary_key=True)
    site_id = Column(String(64), index=True, nullable=False)
    kind = Column(String(24), index=True, nullable=False)
    source_key = Column(String(128), nullable=False)     # client IP, device MAC or username
    source_ip = Column(String(45), nullable=True)
    source_mac = Column(String(17), nullable=True)
    severity = Column(String(16), nullable=False, default="HIGH")
    score = Column(Integer, nullable=False, default=0)    # points inside the current window
    hits = Column(Integer, nullable=False, default=0)     # every indicator ever counted
    indicators = Column(JSON, default=dict)               # {"bait_path": 12, "tool_user_agent": 1}
    samples = Column(JSON, default=list)                  # up to 20 "GET /.env" style lines
    user_agents = Column(JSON, default=list)
    first_seen = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
    last_seen = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
    window_start = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
    alerted_at = Column(DateTime(timezone=True), nullable=True)
    blocked_until = Column(DateTime(timezone=True), nullable=True, index=True)
    status = Column(String(16), nullable=False, default="open", index=True)   # open, dismissed
    dismissed_by = Column(String(64), nullable=True)
