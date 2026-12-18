import ipaddress
import logging
import re
import unicodedata
from datetime import datetime, timedelta, timezone
from typing import Annotated, List, Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from pydantic import BaseModel, Field, StringConstraints, field_validator
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.config import settings
from app.auth import (
    SESSION_COOKIE, check_totp, issue_session, require_admin, require_agent, require_analyst,
    read_session, require_full_admin, revoke_session, verify_password,
)
from app.database import (
    AdminUser, AgentToken, AlertStatus, ApprovalStatus, Asset, AssetRole, AuditEvent, CveIntel, Finding,
    FindingStatus, FleetAlert, audit, get_db,
)
from app.gatekeeper.classifier import (
    AUTH_ELIGIBLE_ROLES, ClassificationResult, classify_discovered_asset, is_laa_randomized_mac,
)
from app.gatekeeper.profile import profile
from app.scanner.auth_readonly import generate_pci_exception_log_csv
from app.overwatch.api import router as overwatch_router
from app import attackwatch
from app.attackwatch_api import router as attackwatch_router
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

# No /docs, /redoc or /openapi.json: a map of every endpoint helps an attacker more than anyone else
app = FastAPI(title="AEGIS Retail Security Hub API", version="1.1.0",
              docs_url=None, redoc_url=None, openapi_url=None)

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# Agents authenticate with a bearer token, not a cookie, so a forged browser request can't use them
CSRF_EXEMPT = {"/api/v1/ingest/passive", "/api/v1/ingest/event"}


@app.middleware("http")
async def csrf_guard(request: Request, call_next):
    """Every state-changing call must carry X-Requested-With: aegis, & any Origin must be ours.

    SameSite=Strict already stops other sites. This also stops a page on a sibling subdomain
    (same site, so SameSite doesn't apply), & plain HTML forms, which can't set custom headers.
    A cross-origin script that tries to set the header triggers a CORS preflight the hub never
    answers."""
    from fastapi.responses import JSONResponse
    from urllib.parse import urlsplit

    if request.method not in SAFE_METHODS and request.url.path not in CSRF_EXEMPT:
        if request.headers.get("x-requested-with") != "aegis":
            return JSONResponse({"detail": "Missing X-Requested-With header"}, status_code=403)
        origin = request.headers.get("origin")
        host = (request.headers.get("host") or "").rsplit(":", 1)[0].strip("[]")
        if origin and (urlsplit(origin).hostname or "") != host:
            return JSONResponse({"detail": "Cross-origin request refused"}, status_code=403)
    return await call_next(request)


# Outermost, so it sees the CSRF guard's refusals as well as the routes' answers
attackwatch.install(app, SESSION_COOKIE, get_db)
app.include_router(attackwatch_router)


@app.exception_handler(StarletteHTTPException)
async def hide_routes_from_strangers(request: Request, exc: StarletteHTTPException):
    """Without a session, a made-up /api/ path answers 401 like a real one. Otherwise ffuf
    with a wordlist maps every route without logging in: 401 = exists, 404 = doesn't."""
    path = request.url.path
    if exc.status_code in (404, 405) and path.startswith("/api/") and not path.startswith("/api/v1/ingest/"):
        request.state.aw_status = exc.status_code
        token = request.cookies.get(SESSION_COOKIE, "")
        if not token or not await run_in_threadpool(_session_is_live, token):
            return JSONResponse({"detail": "Login required"}, status_code=status.HTTP_401_UNAUTHORIZED)
    return await http_exception_handler(request, exc)


def _session_is_live(token: str) -> bool:
    with app.state.attackwatch_db() as db:
        return read_session(db, token) is not None


app.include_router(overwatch_router)

from app.meraki.api import router as meraki_router  # noqa: E402

app.include_router(meraki_router)

from app.cameras_api import router as cameras_router  # noqa: E402

app.include_router(cameras_router)

from app.news.api import router as news_router  # noqa: E402

app.include_router(news_router)

UNKNOWN_IP = "0.0.0.0"
log = logging.getLogger("dcc.api")


_MAC = re.compile(r"^[0-9A-Fa-f]{2}([:-]?)[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}$")


def clean_text(value: Optional[str]) -> Optional[str]:
    """Drop control & invisible format characters (newlines, RTL overrides, zero-width joiners).

    Hostnames & mDNS names come off the wire, so anyone on a store LAN picks them. They end up
    in the dashboard, Teams/Slack alerts & CSV exports, where a newline or bidi override can
    forge extra lines or disguise text."""
    if value is None:
        return None
    out = "".join(ch for ch in value if unicodedata.category(ch)[0] != "C").strip()
    return out or None


def normalise_ip(v: str) -> str:
    try:
        return str(ipaddress.ip_address(v.strip()))
    except ValueError:
        raise ValueError("not an IPv4 or IPv6 address") from None


def normalise_mac(v: str) -> str:
    v = v.strip()
    if not _MAC.match(v):
        raise ValueError("not a MAC address")
    digits = re.sub(r"[^0-9A-Fa-f]", "", v).upper()
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


class PassiveObservationIn(BaseModel):
    """One sighting from a store agent. Every field is checked: a stolen store box or a device
    announcing a crafted name must not get odd strings into the database."""
    site_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    ip_address: str = Field(max_length=45)
    mac_address: str = Field(max_length=17)
    hostname: Optional[str] = Field(None, max_length=253)
    vlan_id: Optional[int] = Field(None, ge=0, le=4095)
    dhcp_fingerprint: Optional[str] = Field(None, max_length=255)
    mdns_services: Optional[List[Annotated[str, StringConstraints(max_length=128)]]] = Field(None, max_length=32)

    @field_validator("ip_address")
    @classmethod
    def _ip(cls, v: str) -> str:
        return normalise_ip(v)

    @field_validator("mac_address")
    @classmethod
    def _mac(cls, v: str) -> str:
        return normalise_mac(v)

    @field_validator("hostname", "dhcp_fingerprint")
    @classmethod
    def _text(cls, v: Optional[str]) -> Optional[str]:
        return clean_text(v)

    @field_validator("mdns_services")
    @classmethod
    def _services(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        if v is None:
            return None
        return [s for s in (clean_text(x) for x in v) if s]


class BulkApproveRequest(BaseModel):
    asset_ids: List[int]
    assigned_role: AssetRole


class LoginRequest(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=1024)
    otp: Optional[str] = Field(None, max_length=10)


class AssetOut(BaseModel):
    id: int
    site_id: str
    ip_address: str
    mac_address: str
    hostname: Optional[str]
    vlan_id: Optional[int]
    role: AssetRole
    status: ApprovalStatus
    vendor: Optional[str] = None
    device_class: Optional[str] = None
    dhcp_fingerprint: Optional[str] = None
    mdns_services: Optional[List[str]] = None
    os_release: Optional[str] = None
    os_family: Optional[str] = None
    auth_scan_eligible: bool = False
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    last_scan_at: Optional[datetime] = None
    open_findings: int = 0

    model_config = {"from_attributes": True}


def _apply_classification(asset: Asset, result: ClassificationResult) -> None:
    asset.role = result.role
    asset.status = result.status
    asset.auth_scan_eligible = result.auth_scan_eligible
    asset.auth_exception_reason = result.auth_exception_reason


def _merge_classification(asset: Asset, result: ClassificationResult) -> None:
    """Decide whether a fresh passive classification may override the stored one.

    Safety outcomes always win: a device that moves into an excluded range or
    turns out to be a printer gets locked down even if an admin approved it.
    Otherwise an admin's decision stands and only PENDING assets are reclassified.
    """
    if result.status == ApprovalStatus.BLOCKED_EXCLUDED:
        _apply_classification(asset, result)
    elif result.role == AssetRole.PRINTER:
        _apply_classification(asset, result)
    elif asset.status in (None, ApprovalStatus.PENDING_APPROVAL):
        _apply_classification(asset, result)


LOGIN_MAX_FAILURES = 5           # one username from one IP
LOGIN_USER_MAX_FAILURES = 25     # one username from anywhere (a botnet guessing one account)
LOGIN_IP_MAX_FAILURES = 20       # one IP across usernames (password spraying)
LOGIN_LOCK_MINUTES = 15


def _client_ip(request: Request) -> Optional[str]:
    # For the audit trail only, never for access decisions: nginx sets X-Real-IP,
    # but a caller hitting port 8443 directly could send any value
    return request.headers.get("x-real-ip") or (request.client.host if request.client else None)


def _failures(db: Session, since: datetime, username: Optional[str] = None, ip: Optional[str] = None) -> int:
    q = select(func.count(AuditEvent.id)).where(AuditEvent.action == "login_failed", AuditEvent.at > since)
    if username is not None:
        q = q.where(AuditEvent.actor == username)
    if ip is not None:
        q = q.where(AuditEvent.client_ip == ip)
    return db.scalar(q) or 0


def _login_locked(db: Session, username: str, ip: Optional[str]) -> bool:
    """Locks are per username+IP first. The old lock was per username only, so anyone who
    could reach the login page could keep 'admin' locked out with 5 bad guesses every 15
    minutes. Now that takes 25 tries from several addresses, and nginx allows each address
    10 a minute. A success resets the username's counts."""
    since = datetime.now(timezone.utc) - timedelta(minutes=LOGIN_LOCK_MINUTES)
    last_ok = db.scalar(select(func.max(AuditEvent.at)).where(
        AuditEvent.actor == username, AuditEvent.action == "login_ok"))
    user_since = max(since, _aware(last_ok)) if last_ok is not None else since
    return (_failures(db, user_since, username=username, ip=ip) >= LOGIN_MAX_FAILURES
            or _failures(db, user_since, username=username) >= LOGIN_USER_MAX_FAILURES
            or (ip is not None and _failures(db, since, ip=ip) >= LOGIN_IP_MAX_FAILURES))


def _login_failed(db: Session, username: str, ip: Optional[str], why: str) -> HTTPException:
    # Separate session: the request session rolls back when we raise
    with Session(bind=db.get_bind()) as log_db:
        audit(log_db, username, "login_failed", client_ip=ip, reason=why)
        log_db.commit()
    attackwatch.note_login_failure(app.state.attackwatch_db, ip)
    if why == "totp":
        _check_stolen_password(db, username, ip)
    return HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid username, password or code")


STOLEN_PASSWORD_TOTP_FAILURES = 3


def _check_stolen_password(db: Session, username: str, ip: Optional[str]) -> None:
    """The password was right & the code was wrong, again. Lockout already stops the guessing,
    but whoever is typing has the password, so a person needs to hear about it now."""
    since = datetime.now(timezone.utc) - timedelta(hours=1)
    with Session(bind=db.get_bind()) as log_db:
        rows = log_db.scalars(select(AuditEvent.detail).where(
            AuditEvent.action == "login_failed", AuditEvent.actor == username, AuditEvent.at > since)).all()
        n = sum(1 for d in rows if (d or {}).get("reason") == "totp")
        if n < STOLEN_PASSWORD_TOTP_FAILURES:
            return
        row = attackwatch.record_site(log_db, attackwatch.HUB, "stolen_password", username, "CRITICAL",
                                      ip=ip, detail={"totp_failures": n}, sample=f"wrong TOTP code from {ip}")
        log_db.commit()
        if row is not None:
            attackwatch.queue_alert(row)


@app.post("/api/v1/auth/login")
def login(req: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = _client_ip(request)
    username = req.username
    # Lockout lives in Postgres so all 4 uvicorn workers share the same count
    if attackwatch.is_honeytoken_password(req.password):
        # Only someone who read the fake /.env knows this password
        attackwatch.note_honeytoken_login(app.state.attackwatch_db, ip, username)
        raise _login_failed(db, username, ip, "honeytoken")
    if _login_locked(db, username, ip):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            f"Too many failed logins. Try again in {LOGIN_LOCK_MINUTES} minutes.")
    user = db.scalars(select(AdminUser).where(AdminUser.username == username)).one_or_none()
    # verify_password runs scrypt even for unknown users, so timing doesn't reveal real usernames
    ok = verify_password(req.password, user.password_hash if user else None)
    if user is None or not user.is_active or not ok:
        raise _login_failed(db, username, ip, "password")
    if user.totp_secret:
        if not req.otp:
            # Right password, no code yet: not a failure, the dashboard asks for the code
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "mfa_required")
        if not check_totp(user, req.otp.strip()):
            raise _login_failed(db, username, ip, "totp")
    elif settings.require_mfa:
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "This hub requires a second factor. Ask an admin to run: "
                            f"python -m app.manage enable-mfa {user.username}")
    audit(db, user.username, "login_ok", client_ip=ip, mfa=bool(user.totp_secret))
    token = issue_session(db, user.username, ip, request.headers.get("user-agent"))
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=settings.session_ttl_minutes * 60,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/",
    )
    return {"username": user.username, "role": user.role}


@app.post("/api/v1/auth/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    # Ends the session on the server too: a copied cookie stops working at the same moment
    revoke_session(db, request.cookies.get(SESSION_COOKIE, ""))
    response.delete_cookie(SESSION_COOKIE, path="/", secure=settings.cookie_secure, httponly=True,
                           samesite="strict")
    return {"ok": True}


@app.get("/api/v1/auth/me")
def me(admin: AdminUser = Depends(require_admin)):
    return {"username": admin.username, "role": admin.role, "mfa": bool(admin.totp_secret)}


def _check_agent(site_id: str, agent: AgentToken, request: Request) -> None:
    # A store's token only vouches for that store's reports
    if site_id != agent.site_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Token is not valid for this site_id")
    if settings.agent_mtls_required:
        # nginx on the agent port verified the certificate against the CA and passes the
        # result here; the hub has no published port, so these headers can't be forged
        verified = request.headers.get("x-agent-cert-verify") == "SUCCESS"
        if not verified or request.headers.get("x-agent-cert-cn") != site_id:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Client certificate for this site_id required")


class NetworkEventIn(BaseModel):
    """Something a store agent saw that isn't a device sighting. Today: one device ARP-asking
    for many addresses in a short window, which is what a host or port scan looks like from
    a passive listener (nmap, or ARTEX's TCP connect scanner, both make the kernel ARP for
    every address they touch)."""
    site_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    kind: Literal["arp_sweep"]
    mac_address: str = Field(max_length=17)
    ip_address: str = Field(max_length=45)
    vlan_id: Optional[int] = Field(None, ge=0, le=4095)
    distinct_targets: int = Field(ge=1, le=65536)
    window_seconds: int = Field(ge=1, le=3600)
    sample_targets: List[Annotated[str, StringConstraints(max_length=45)]] = Field(default_factory=list, max_length=10)

    @field_validator("mac_address")
    @classmethod
    def _mac(cls, v: str) -> str:
        return normalise_mac(v)

    @field_validator("ip_address")
    @classmethod
    def _ip(cls, v: str) -> str:
        return normalise_ip(v)

    @field_validator("sample_targets")
    @classmethod
    def _targets(cls, v: List[str]) -> List[str]:
        out = []
        for t in v:
            try:
                out.append(str(ipaddress.ip_address(t.strip())))
            except ValueError:
                raise ValueError("sample_targets must be IP addresses") from None
        return out


@app.post("/api/v1/ingest/event")
def ingest_event(ev: NetworkEventIn, request: Request, agent: AgentToken = Depends(require_agent),
                 db: Session = Depends(get_db)):
    _check_agent(ev.site_id, agent, request)
    mac = ev.mac_address
    if mac in {m.upper() for m in settings.sweep_ignore_macs}:
        return {"alerted": False, "reason": "ignored"}
    asset = db.scalars(select(Asset).where(Asset.site_id == ev.site_id, Asset.mac_address == mac)).one_or_none()
    # Store routers ARP for every client when they renew their tables; that's their job
    if asset is not None and asset.status == ApprovalStatus.APPROVED and asset.role == AssetRole.STORE_ROUTER:
        return {"alerted": False, "reason": "store router"}
    # An unknown box scanning the store is worse than an approved PC doing it (which might be IT)
    approved = asset is not None and asset.status == ApprovalStatus.APPROVED
    row = attackwatch.record_site(
        db, ev.site_id, "lan_sweep", mac, "HIGH" if approved else "CRITICAL", ip=ev.ip_address, mac=mac,
        detail={"distinct_targets": ev.distinct_targets, "window_seconds": ev.window_seconds,
                "vlan_id": ev.vlan_id, "asset_id": asset.id if asset else None},
        sample=f"ARP for {', '.join(ev.sample_targets[:5])}" if ev.sample_targets else None)
    audit(db, f"agent:{agent.site_id}", "lan_sweep_reported", f"mac:{mac}", client_ip=_client_ip(request),
          ip=ev.ip_address, targets=ev.distinct_targets, seconds=ev.window_seconds)
    if row is not None:
        db.flush()
        attackwatch.queue_alert(row)
    return {"alerted": row is not None}


@app.post("/api/v1/ingest/passive")
def ingest_passive(
    obs: PassiveObservationIn,
    request: Request,
    agent: AgentToken = Depends(require_agent),
    db: Session = Depends(get_db),
):
    _check_agent(obs.site_id, agent, request)
    mac = obs.mac_address
    now = datetime.now(timezone.utc)
    known = db.scalar(select(Asset.id).where(Asset.site_id == obs.site_id, Asset.mac_address == mac))
    if known is None and _new_devices_last_hour(db, obs.site_id, now) >= settings.ingest_new_devices_per_site_hour:
        log.warning("Site %s hit %s new devices in an hour; refusing %s", obs.site_id,
                    settings.ingest_new_devices_per_site_hour, mac)
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many new devices from this site this hour")
    # ARP and DHCP for a new device often arrive in the same millisecond. Insert-if-absent
    # makes the second one a no-op instead of a unique-constraint 500, and the row lock
    # below makes the two merges run one after the other so neither loses fields.
    created = db.execute(
        _insert_ignore(db, Asset).values(site_id=obs.site_id, mac_address=mac, ip_address=obs.ip_address,
                                     status=ApprovalStatus.PENDING_APPROVAL, first_seen=now, last_seen=now)
        .on_conflict_do_nothing(index_elements=["site_id", "mac_address"])
    ).rowcount
    asset = db.scalars(
        select(Asset).where(Asset.site_id == obs.site_id, Asset.mac_address == mac).with_for_update()
    ).one()
    is_new = created == 1

    # Merge what this observation adds; never overwrite known facts with blanks
    if is_new:
        asset.ip_seen_at = now
    ip_event = _merge_ip(asset, obs.ip_address, now)
    if obs.hostname:
        asset.hostname = obs.hostname
    if obs.vlan_id is not None:
        asset.vlan_id = obs.vlan_id
    if obs.dhcp_fingerprint:
        asset.dhcp_fingerprint = obs.dhcp_fingerprint
    if obs.mdns_services:
        asset.mdns_services = sorted(set(asset.mdns_services or []) | set(obs.mdns_services))
    asset.last_seen = datetime.now(timezone.utc)

    result = classify_discovered_asset(
        ip_address=asset.ip_address,
        mac_address=mac,
        vlan_id=asset.vlan_id,
        dhcp_fingerprint=asset.dhcp_fingerprint,
        mdns_services=asset.mdns_services,
        excluded_ips=settings.excluded_ips,
        sensitive_vlans=settings.sensitive_vlans,
    )
    _merge_classification(asset, result)
    db.flush()
    if is_new and _is_rogue_candidate(db, asset):
        _queue_rogue_alert(asset)
    if ip_event is not None:
        kind, old_ip, new_ip = ip_event
        audit(db, f"agent:{agent.site_id}", f"asset_ip_{kind}", f"asset:{asset.id}",
              client_ip=_client_ip(request), mac=mac, old_ip=old_ip, new_ip=new_ip)
        if kind == "conflict":
            _queue_ip_conflict_alert(asset, old_ip, new_ip)
    return {"asset_id": asset.id, "status": asset.status, "role": asset.role}


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    return dt.replace(tzinfo=timezone.utc) if dt is not None and dt.tzinfo is None else dt


def _new_devices_last_hour(db: Session, site_id: str, now: datetime) -> int:
    return db.scalar(select(func.count(Asset.id)).where(
        Asset.site_id == site_id, Asset.first_seen >= now - timedelta(hours=1))) or 0


def _merge_ip(asset: Asset, ip: str, now: datetime) -> Optional[tuple[str, str, str]]:
    """Decide whether a reported IP may become the asset's scan target.

    Anyone on a store LAN can send an ARP packet claiming an approved PC's MAC at an IP they
    own. If the hub took that at face value, the next nightly scan would fingerprint the
    attacker's machine, & a fake vulnerable banner there could get the real PC quarantined.

    Unapproved devices aren't scanned, so their IP updates straight away. For approved ones a
    new IP only takes over once it has been reported for IP_MOVE_CONFIRM_MINUTES & the old IP
    has gone quiet since. If the old IP keeps answering while a new one claims the same MAC,
    that's a conflict: the scan target stays put & admins are told.

    Returns ("moved" | "conflict", old_ip, new_ip) when something worth recording happened."""
    if not ip or ip == UNKNOWN_IP:
        return None
    current = asset.ip_address
    if asset.status != ApprovalStatus.APPROVED or not current or current == UNKNOWN_IP:
        asset.ip_address, asset.ip_seen_at = ip, now
        asset.pending_ip = asset.pending_ip_since = None
        return None
    pending_since = _aware(asset.pending_ip_since)
    if ip == current:
        asset.ip_seen_at = now
        if asset.pending_ip and pending_since is not None:
            claimed = asset.pending_ip
            asset.pending_ip = asset.pending_ip_since = None
            last = _aware(asset.ip_conflict_at)
            asset.ip_conflict_at = now
            # One alert per asset every 6 hours, however long the fight goes on
            if last is None or now - last > timedelta(hours=6):
                return "conflict", current, claimed
        return None
    if asset.pending_ip != ip or pending_since is None:
        asset.pending_ip, asset.pending_ip_since = ip, now
        return None
    seen = _aware(asset.ip_seen_at)
    if now - pending_since >= timedelta(minutes=settings.ip_move_confirm_minutes) and (
            seen is None or seen < pending_since):
        asset.ip_address, asset.ip_seen_at, asset.ip_changed_at = ip, now, now
        asset.pending_ip = asset.pending_ip_since = None
        return "moved", current, ip
    return None


def _queue_ip_conflict_alert(asset: Asset, old_ip: str, new_ip: str) -> None:
    try:
        from app.celery_app import notify_ip_conflict

        notify_ip_conflict.delay(asset.site_id, asset.mac_address, old_ip, new_ip, asset.hostname)
    except Exception as exc:  # noqa: BLE001 - alerting trouble must never block ingest
        log.warning("Could not queue IP conflict alert for %s: %s", asset.mac_address, exc)


def _insert_ignore(db: Session, model):
    """INSERT ... ON CONFLICT for the database in use (Postgres in production, SQLite in tests)."""
    from sqlalchemy.dialects import postgresql, sqlite
    dialect = db.get_bind().dialect.name
    return (postgresql.insert if dialect == "postgresql" else sqlite.insert)(model)


def _is_rogue_candidate(db: Session, asset: Asset) -> bool:
    """New, non-randomized MAC, awaiting approval, at a site that finished onboarding."""
    if asset.status != ApprovalStatus.PENDING_APPROVAL or is_laa_randomized_mac(asset.mac_address):
        return False
    first = db.scalar(select(func.min(Asset.first_seen)).where(Asset.site_id == asset.site_id, Asset.id != asset.id))
    if first is None:
        return False
    if first.tzinfo is None:
        first = first.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - first > timedelta(days=settings.rogue_device_after_days)


def _queue_rogue_alert(asset: Asset) -> None:
    try:
        from app.celery_app import notify_rogue

        notify_rogue.delay(asset.site_id, asset.ip_address, asset.mac_address)
    except Exception as exc:  # noqa: BLE001 - alerting trouble must never block ingest
        log.warning("Could not queue rogue-device alert for %s: %s", asset.mac_address, exc)


@app.get("/api/v1/assets", response_model=List[AssetOut])
def list_assets(
    response: Response,
    status: Optional[ApprovalStatus] = None,
    site_id: Optional[str] = None,
    role: Optional[AssetRole] = None,
    q: Optional[str] = None,
    limit: Optional[int] = None,
    offset: int = 0,
    _admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Assets, filtered for the dashboard. X-Total-Count carries the match count before paging."""
    query = select(Asset)
    if status is not None:
        query = query.where(Asset.status == status)
    if site_id:
        query = query.where(Asset.site_id == site_id)
    if role is not None:
        query = query.where(Asset.role == role)
    if q:
        like = f"%{q.strip()[:64]}%"
        query = query.where(or_(Asset.hostname.ilike(like), Asset.ip_address.ilike(like),
                                Asset.mac_address.ilike(like), Asset.site_id.ilike(like)))
    response.headers["X-Total-Count"] = str(db.scalar(select(func.count()).select_from(query.subquery())) or 0)
    query = query.order_by(Asset.site_id, Asset.ip_address, Asset.id).offset(max(offset, 0))
    if limit is not None:
        query = query.limit(min(max(limit, 1), 1000))
    assets = db.scalars(query).all()
    counts = dict(db.execute(
        select(Finding.asset_id, func.count(Finding.id))
        .where(Finding.status == FindingStatus.OPEN, Finding.asset_id.in_([a.id for a in assets] or [-1]))
        .group_by(Finding.asset_id)
    ).all())
    out = []
    for asset in assets:
        item = AssetOut.model_validate(asset)
        # Vendor & likely device class help an admin decide before approving
        info = profile(asset)
        item.vendor, item.device_class = info["vendor"], info["device_class"]
        item.open_findings = counts.get(asset.id, 0)
        out.append(item)
    return out


@app.get("/api/v1/findings")
def list_findings(
    site_id: Optional[str] = None,
    asset_id: Optional[int] = None,
    limit: int = 500,
    _admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Open findings for one site or one asset, worst first, for the store drill-down."""
    if not site_id and asset_id is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Give site_id or asset_id")
    query = (select(Finding, Asset).join(Asset, Asset.id == Finding.asset_id)
             .where(Finding.status == FindingStatus.OPEN))
    if site_id:
        query = query.where(Asset.site_id == site_id)
    if asset_id is not None:
        query = query.where(Asset.id == asset_id)
    rows = db.execute(query.order_by(Finding.cvss_score.desc().nulls_last(), Finding.cve_id)
                      .limit(min(max(limit, 1), 2000))).all()
    return [{
        "id": f.id, "cve_id": f.cve_id, "advisory_id": f.advisory_id, "package": f.package_or_cpe,
        "installed_version": f.installed_version, "fixed_version": f.fixed_version,
        "patch_available": f.patch_available, "distro_priority": f.distro_priority, "cvss_score": f.cvss_score,
        "first_seen": f.first_seen.isoformat() if f.first_seen else None,
        "asset_id": a.id, "site_id": a.site_id, "hostname": a.hostname, "ip_address": a.ip_address,
        "role": a.role.value if a.role else None,
    } for f, a in rows]


@app.post("/api/v1/gatekeeper/bulk-approve")
def day1_bulk_approve(
    req: BulkApproveRequest,
    request: Request,
    admin: AdminUser = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Day-1 Bulk-Approve workflow for initial multi-site onboarding."""
    approved = []
    assets = db.scalars(select(Asset).where(Asset.id.in_(req.asset_ids))).all()
    for asset in assets:
        if asset.status != ApprovalStatus.PENDING_APPROVAL:
            continue
        asset.role = req.assigned_role
        asset.status = ApprovalStatus.APPROVED
        asset.auth_scan_eligible = req.assigned_role in AUTH_ELIGIBLE_ROLES
        asset.auth_exception_reason = (
            None if asset.auth_scan_eligible
            else f"PCI DSS 11.3.1.2 Exception: {req.assigned_role.value} excluded from credentialed scanning."
        )
        approved.append(asset.id)
    if approved:
        audit(db, admin.username, "assets_approved", target=",".join(map(str, sorted(approved))),
              client_ip=_client_ip(request), role=req.assigned_role.value, count=len(approved))
    return {"approved_count": len(approved), "approved_ids": sorted(approved)}


class AlertOut(BaseModel):
    id: int
    cve_id: Optional[str]
    title: str
    headline: Optional[str] = None
    packages: List[str] = []
    severity: str
    composite_risk_score: float
    in_cisa_kev: bool
    epss_score: float
    patch_available: Optional[bool]
    affected_site_ids: List[str]
    affected_asset_ids: List[int]
    status: AlertStatus
    requires_unverified_warning: bool = False
    ui_warning_banner: Optional[str] = None
    remediation: Optional[dict] = None

    model_config = {"from_attributes": True}


class AlertStatusIn(BaseModel):
    status: AlertStatus


@app.get("/api/v1/alerts", response_model=List[AlertOut])
def list_alerts(
    include_resolved: bool = False,
    _admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    query = select(FleetAlert).order_by(FleetAlert.composite_risk_score.desc(), FleetAlert.id)
    if not include_resolved:
        query = query.where(FleetAlert.status != AlertStatus.RESOLVED)
    out = []
    for a in db.scalars(query).all():
        item = AlertOut.model_validate(a)
        payload = a.remediation_payload or {}
        if payload:
            # local_context holds internal identifiers for the hub's own use; keep it off the wire
            item.remediation = {k: v for k, v in payload.items() if k != "local_context"}
        item.requires_unverified_warning = bool(payload.get("requires_unverified_warning")) or a.patch_available is False
        item.ui_warning_banner = payload.get("ui_warning_banner") or (
            "No vendor patch yet: containment only, admin review required" if a.patch_available is False else None)
        out.append(item)
    return out


@app.post("/api/v1/alerts/{alert_id}/status")
def set_alert_status(
    alert_id: int,
    body: AlertStatusIn,
    request: Request,
    admin: AdminUser = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    alert = db.get(FleetAlert, alert_id)
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    audit(db, admin.username, "alert_status", target=f"{alert.id}:{alert.cve_id}",
          client_ip=_client_ip(request), old=alert.status.value, new=body.status.value)
    alert.status = body.status
    return {"id": alert.id, "status": alert.status}


@app.get("/api/v1/alerts/{alert_id}/findings")
def alert_findings(alert_id: int, _admin: AdminUser = Depends(require_admin), db: Session = Depends(get_db)):
    alert = db.get(FleetAlert, alert_id)
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    rows = db.execute(
        select(Finding, Asset).join(Asset, Asset.id == Finding.asset_id)
        .where(Finding.cve_id == alert.cve_id, Finding.status == FindingStatus.OPEN,
               Asset.id.in_(alert.affected_asset_ids or [-1]))
    ).all()
    return [{
        "asset_id": a.id, "site_id": a.site_id, "ip_address": a.ip_address, "hostname": a.hostname,
        "package": f.package_or_cpe, "installed_version": f.installed_version, "fixed_version": f.fixed_version,
        "advisory_id": f.advisory_id,
    } for f, a in rows]


@app.get("/api/v1/sites")
def list_sites(_admin: AdminUser = Depends(require_admin), db: Session = Depends(get_db)):
    """Per-site counts for the overview, topology and store pages."""
    assets = db.execute(select(Asset.site_id, Asset.status, func.count()).group_by(Asset.site_id, Asset.status)).all()
    findings = dict(db.execute(
        select(Asset.site_id, func.count(Finding.id)).join(Finding, Finding.asset_id == Asset.id)
        .where(Finding.status == FindingStatus.OPEN).group_by(Asset.site_id)
    ).all())
    last_seen = dict(db.execute(select(Asset.site_id, func.max(Asset.last_seen)).group_by(Asset.site_id)).all())
    blank = {"assets": 0, "pending": 0, "open_findings": 0, "last_seen": None}
    sites: dict[str, dict] = {}
    for site_id, st, n in assets:
        s = sites.setdefault(site_id, {"site_id": site_id, **blank})
        s["assets"] += n
        if st == ApprovalStatus.PENDING_APPROVAL:
            s["pending"] += n
    for site_id, n in findings.items():
        sites.setdefault(site_id, {"site_id": site_id, **blank})["open_findings"] = n
    for site_id, seen in last_seen.items():
        if site_id in sites and seen is not None:
            sites[site_id]["last_seen"] = (seen if seen.tzinfo else seen.replace(tzinfo=timezone.utc)).isoformat()
    return sorted(sites.values(), key=lambda s: s["site_id"])


@app.get("/api/v1/health")
def health():
    return {"ok": True}


@app.get("/api/v1/audit")
def audit_log(limit: int = 200, _admin: AdminUser = Depends(require_full_admin), db: Session = Depends(get_db)):
    rows = db.scalars(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(min(max(limit, 1), 1000))).all()
    return [{"at": r.at.isoformat() if r.at else None, "actor": r.actor, "action": r.action,
             "target": r.target, "client_ip": r.client_ip, "detail": r.detail or {}} for r in rows]


@app.get("/api/v1/compliance/pci-exception-log")
def export_pci_exception_log(
    request: Request,
    admin: AdminUser = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    assets = list(db.scalars(select(Asset)).all())
    csv_data = generate_pci_exception_log_csv(assets)
    audit(db, admin.username, "pci_export", client_ip=_client_ip(request), rows=len(assets))
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=pci_dss_11_3_1_2_exceptions.csv"},
    )
