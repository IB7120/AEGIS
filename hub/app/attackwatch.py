"""Attack watch: spot scanners & AI pen-test agents probing AEGIS, then alert & block them.

The playbooks in tools like ARTEX (an open-source team of LLM agents that runs ffuf, nuclei,
bbot, curl & a headless browser) leave the same marks every time: a burst of guessed paths
from a wordlist (/.env, /swagger.json, /graphql, /mcp), tool User-Agents, injection strings
in the query, forged bearer tokens, X-Forwarded-For headers to dodge rate limits, HTTP
method swaps & login guessing. A person using the dashboard does none of that. The
dashboard uses hash routes (#/alerts), so a browser never asks nginx for any path but /,
/index.html & /assets/*; nginx sends every other path to the tripwire here.

Each odd request adds points to the client's row in security_events. Crossing
ATTACK_SCORE_THRESHOLD inside ATTACK_WINDOW_MINUTES raises one alert (Teams, Slack, the
Overwatch list) and refuses that IP's API calls for ATTACK_BLOCK_MINUTES. Ordinary
requests write nothing, so the cost lands only on the attacker's traffic.

The client IP comes from X-Real-IP, which nginx overwrites on every request. The hub's own
port isn't published, so nobody else can set it. A request without it (a test client, a
healthcheck inside the container) is never scored or blocked.
"""
import base64
import hashlib
import hmac
import ipaddress
import logging
import re
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterator, Optional
from urllib.parse import unquote_plus

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import SecurityEvent, audit

log = logging.getLogger("aegis.attackwatch")

TRIPWIRE_PATH = "/api/v1/tw"
HUB = "HUB"
# Paths a real client uses that must never score
_EXEMPT = ("/api/v1/health", "/api/v1/ingest/")

# --- What counts -------------------------------------------------------------

POINTS = {
    "bait_path": 10,           # /.env, /swagger.json, /graphql, /wp-admin ...
    "unknown_path": 1,         # any other path the dashboard never requests
    "api_not_found": 1,        # /api/v1/<guess>
    "method_swap": 2,          # 405: GET → PUT/PATCH/DELETE on the same route
    "bad_input": 1,            # 422: fuzzed body or query
    "no_csrf_header": 2,       # a write without X-Requested-With: scripts, not the dashboard
    "tool_user_agent": 2,      # ffuf, nuclei, sqlmap, curl ... without a session cookie
    "injection_payload": 5,    # ../, $ne, ' or 1=1, ${jndi:, OAST callback domains ...
    "token_forgery": 5,        # Bearer token on a dashboard route (alg:none, forged JWTs)
    "spoofed_proxy_header": 3,  # X-Forwarded-For & friends, to dodge per-IP limits
    "login_failed": 2,
    "honeytoken": 100,         # the bait credentials from /.env came back
}

LABELS = {
    "bait_path": "asked for files that only exist on other apps (/.env, /swagger.json, /graphql)",
    "unknown_path": "guessed paths",
    "api_not_found": "guessed API routes",
    "method_swap": "swapped HTTP methods on real routes",
    "bad_input": "sent malformed input",
    "no_csrf_header": "sent writes without the dashboard's header",
    "tool_user_agent": "used a scanner or script User-Agent",
    "injection_payload": "sent injection strings",
    "token_forgery": "sent forged bearer tokens",
    "spoofed_proxy_header": "sent X-Forwarded-For style headers to dodge rate limits",
    "login_failed": "failed logins",
    "honeytoken": "used the bait credentials from the fake /.env",
}

# Paths from the ffuf/nuclei/bbot wordlists that AEGIS doesn't have. Hitting one is a guess.
_BAIT = re.compile(
    r"(^|/)(\.env(\.\w+)?|\.git|\.svn|\.hg|\.ds_store|\.aws|\.ssh|\.htaccess|\.htpasswd|\.npmrc|"
    r"\.dockerenv|docker-compose\.ya?ml|config\.(json|ya?ml|php)|web\.config|"
    r"wp-(admin|login|content|includes|json)|xmlrpc\.php|phpmyadmin|phpinfo|"
    r"server-status|server-info|actuator|jolokia|"
    r"swagger(-ui)?(\.json|\.ya?ml|\.html)?|openapi(\.json|\.ya?ml)|api-docs|v2/api-docs|v3/api-docs|redoc|"
    r"graphql|graphiql|playground|altair|voyager|"
    r"mcp|sse|\.well-known/(mcp|ai-plugin)|"
    r"v1/(chat/completions|completions|messages|embeddings|models)|api/(chat|generate)|"
    r"console|debug|metrics|prometheus|jwks(\.json)?|\.well-known/openid-configuration|"
    r"manager/html|jenkins|solr|kibana|grafana|druid|"
    r"cgi-bin|admin\.php|login\.php|shell|cmd|"
    r"backup|dump|[^/]+\.(sql|bak|old|orig|swp|zip|tar|tgz|gz|7z|rar|db|sqlite|log|ini|cfg|conf|php|aspx?|jsp|cgi|pl))"
    r"(/|$|\?)",
    re.I,
)

_TOOL_UA = re.compile(
    r"ffuf|fuzz faster|nuclei|projectdiscovery|httpx|katana|subfinder|sqlmap|nikto|nmap|masscan|zgrab|"
    r"gobuster|feroxbuster|dirsearch|dirbuster|wfuzz|kiterunner|bbot|jwt_tool|wpscan|whatweb|arachni|"
    r"python-requests|python-httpx|python-urllib|aiohttp|go-http-client|okhttp|curl/|wget/|libwww|"
    r"headlesschrome|playwright|puppeteer|phantomjs|selenium|interactsh|burp|owasp zap|zaproxy",
    re.I,
)

_INJECTION = re.compile(
    r"\.\./|\.\.\\|%2e%2e|%252e|\$(ne|gt|lt|regex|where|exists)\b|<script|javascript:|onerror\s*=|"
    r"\bunion\b.{0,40}\bselect\b|'\s*or\s*'?\d'?\s*=\s*'?\d|\bsleep\s*\(\s*\d|waitfor\s+delay|"
    r"\{\{.{0,20}\}\}|\$\{jndi:|\$\{[^}]{0,40}\}|<%=|file://|gopher://|dict://|"
    r"169\.254\.169\.254|metadata\.google\.internal|/etc/passwd|win\.ini|<!entity|<!doctype\s+\w+\s*\[|"
    r"oast\.(fun|pro|live|site|online|me)|interact\.sh|interactsh|dnslog\.|burpcollaborator|"
    r"\bcanarytokens\b|requestbin|webhook\.site",
    re.I,
)

_SPOOF_HEADERS = ("x-forwarded-for", "x-forwarded-host", "x-original-url", "x-rewrite-url", "x-host",
                  "x-client-ip", "true-client-ip", "x-cluster-client-ip", "forwarded", "x-originating-ip",
                  "x-remote-ip", "x-remote-addr", "cf-connecting-ip")


def classify(method: str, path: str, query: str, headers: dict, status: int, *,
             has_session_cookie: bool, tripwire: bool) -> list[str]:
    """Pure: one request in, the list of indicator kinds out. headers keys are lower case."""
    found: list[str] = []
    decoded = unquote_plus(unquote_plus(path + ("?" + query if query else "")))
    if tripwire:
        found.append("bait_path" if _BAIT.search(path) else "unknown_path")
    elif path.startswith("/api/"):
        if status == 404:
            found.append("bait_path" if _BAIT.search(path[len("/api"):]) else "api_not_found")
        elif status == 405:
            found.append("method_swap")
        elif status == 422:
            found.append("bad_input")
        elif status == 403 and method not in ("GET", "HEAD", "OPTIONS") and \
                headers.get("x-requested-with") != "aegis":
            found.append("no_csrf_header")
    if _INJECTION.search(decoded) or _INJECTION.search(path + "?" + query):
        found.append("injection_payload")
    auth = headers.get("authorization", "")
    if auth.lower().startswith("bearer ") and not path.startswith("/api/v1/ingest/"):
        found.append("token_forgery")
    if any(h in headers for h in _SPOOF_HEADERS):
        found.append("spoofed_proxy_header")
    if not has_session_cookie and _TOOL_UA.search(headers.get("user-agent", "")):
        found.append("tool_user_agent")
    if settings.attack_honeytokens and _uses_honeytoken(headers):
        found.append("honeytoken")
    return found


# --- Bait credentials ----------------------------------------------------------

def _canary(label: str, length: int) -> str:
    """Stable per install (derived from SECRET_KEY), so a restart doesn't change the bait."""
    digest = hmac.new(settings.secret_key.encode(), f"aegis-canary:{label}".encode(), hashlib.sha256).digest()
    return base64.b32encode(digest).decode().lower().rstrip("=")[:length]


def canary_password() -> str:
    return "Aegis-" + _canary("password", 18)


def canary_meraki_key() -> str:
    return _canary("meraki", 40)


def bait_env() -> str:
    """Looks like a careless deployment's .env. Nothing in it is real."""
    return (
        "# AEGIS hub\n"
        "POSTGRES_USER=dcc_admin\n"
        f"POSTGRES_PASSWORD={_canary('postgres', 24)}\n"
        "ADMIN_USERNAME=admin\n"
        f"ADMIN_PASSWORD={canary_password()}\n"
        f"MERAKI_API_KEY={canary_meraki_key()}\n"
        "MERAKI_ORG_ID=549236\n"
        f"SECRET_KEY={_canary('secret', 48)}\n"
    )


def is_honeytoken_password(password: str) -> bool:
    return settings.attack_honeytokens and hmac.compare_digest(password or "", canary_password())


def _uses_honeytoken(headers: dict) -> bool:
    blob = " ".join(str(v) for v in headers.values())
    return canary_meraki_key() in blob or canary_password() in blob


# --- Scoring -----------------------------------------------------------------

def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    return dt.replace(tzinfo=timezone.utc) if dt is not None and dt.tzinfo is None else dt


def is_allowed(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for net in settings.attack_allow_ips:
        try:
            if addr in ipaddress.ip_network(net, strict=False):
                return True
        except ValueError:
            continue
    return False


def _get_or_create(db: Session, site_id: str, kind: str, key: str, now: datetime) -> SecurityEvent:
    row = db.scalars(select(SecurityEvent).where(
        SecurityEvent.site_id == site_id, SecurityEvent.kind == kind,
        SecurityEvent.source_key == key).with_for_update()).one_or_none()
    if row is None:
        row = SecurityEvent(site_id=site_id, kind=kind, source_key=key, score=0, hits=0, indicators={},
                            samples=[], user_agents=[], first_seen=now, last_seen=now, window_start=now,
                            status="open", severity="HIGH")
        db.add(row)
        db.flush()
    return row


def _add(row: SecurityEvent, kinds: list[str], sample: Optional[str], ua: Optional[str], now: datetime) -> None:
    if now - _aware(row.window_start) > timedelta(minutes=settings.attack_window_minutes):
        row.window_start, row.score = now, 0
    counts = dict(row.indicators or {})
    for k in kinds:
        counts[k] = counts.get(k, 0) + 1
        row.score = (row.score or 0) + POINTS.get(k, 1)
    row.indicators = counts
    row.hits = (row.hits or 0) + len(kinds)
    row.last_seen = now
    if sample and len(row.samples or []) < 20:
        row.samples = list(row.samples or []) + [sample[:200]]
    if ua and ua not in (row.user_agents or []) and len(row.user_agents or []) < 5:
        row.user_agents = list(row.user_agents or []) + [ua[:200]]


def record_hub(db: Session, ip: str, kinds: list[str], sample: Optional[str] = None,
               user_agent: Optional[str] = None, now: Optional[datetime] = None) -> Optional[SecurityEvent]:
    """Adds this request's indicators to the client's row. Returns the row when it has just
    crossed the threshold (alert now), else None."""
    now = now or _now()
    honey = "honeytoken" in kinds
    kind = "honeytoken" if honey else "hub_probe"
    row = _get_or_create(db, HUB, kind, ip, now)
    row.source_ip = ip
    _add(row, kinds, sample, user_agent, now)
    row.severity = "CRITICAL" if honey else "HIGH"
    if row.score < settings.attack_score_threshold or is_allowed(ip):
        return None
    if settings.attack_block_minutes > 0:
        until = now + timedelta(minutes=settings.attack_block_minutes)
        if _aware(row.blocked_until) is None or _aware(row.blocked_until) < until:
            if _aware(row.blocked_until) is None or _aware(row.blocked_until) < now:
                audit(db, "attackwatch", "client_blocked", ip, client_ip=ip, score=row.score,
                      until=until.isoformat(), indicators=row.indicators)
            row.blocked_until = until
            remember_block(ip, until)
    already = _aware(row.alerted_at)
    if already is not None and already >= _aware(row.window_start) and row.status == "open":
        return None
    row.alerted_at, row.status, row.dismissed_by = now, "open", None
    return row


def record_site(db: Session, site_id: str, kind: str, key: str, severity: str, *, ip: Optional[str] = None,
                mac: Optional[str] = None, detail: Optional[dict] = None, sample: Optional[str] = None,
                realert_hours: int = 6, now: Optional[datetime] = None) -> Optional[SecurityEvent]:
    """One event that is an alert on its own (a LAN sweep, a stolen password). Returns the row
    when an alert should go out: the first time, or again after realert_hours of quiet."""
    now = now or _now()
    row = _get_or_create(db, site_id, kind, key, now)
    row.source_ip, row.source_mac = ip or row.source_ip, mac or row.source_mac
    _add(row, [kind], sample, None, now)
    counts = dict(row.indicators or {})
    for k, v in (detail or {}).items():
        counts[k] = v
    row.indicators = counts
    row.severity = severity
    last = _aware(row.alerted_at)
    if last is not None and now - last < timedelta(hours=realert_hours) and row.status == "open":
        return None
    row.alerted_at, row.status, row.dismissed_by = now, "open", None
    return row


def describe(row: SecurityEvent) -> str:
    """One plain line for chat & the Overwatch list. Every value here came from outside, so
    dispatch.plain_text() still runs over it before it reaches Teams or Slack."""
    counts = row.indicators or {}
    if row.kind == "lan_sweep":
        return (f"Device {row.source_mac} ({row.source_ip}) on {row.site_id} asked for "
                f"{counts.get('distinct_targets', '?')} addresses in {counts.get('window_seconds', '?')} s: "
                f"a host or port scan from inside the store")
    if row.kind == "stolen_password":
        return (f"Someone typed the right password for {row.source_key} but the wrong TOTP code "
                f"{counts.get('totp_failures', '?')} times (last from {row.source_ip}). Treat the password as stolen")
    if row.kind == "honeytoken":
        return (f"{row.source_ip} used the bait credentials from the fake /.env. Only a scanner or "
                f"attacker reads that file; this is an attack in progress")
    parts = [f"{LABELS.get(k, k)} ({n}x)" if n > 1 else LABELS.get(k, k)
             for k, n in sorted(counts.items(), key=lambda kv: -kv[1] * POINTS.get(kv[0], 1))[:4]]
    return f"{row.source_ip} probed the AEGIS hub: " + "; ".join(parts)


def queue_alert(row: SecurityEvent) -> None:
    line = describe(row)
    blocked = _aware(row.blocked_until)
    if row.site_id == HUB and blocked is not None and blocked > _now():
        line += f". API blocked for {settings.attack_block_minutes} min"
    title = {"lan_sweep": "AEGIS: scan inside a store", "stolen_password": "AEGIS: password likely stolen",
             "honeytoken": "AEGIS: bait credentials used"}.get(row.kind, "AEGIS: attack on the hub")
    log.warning("[ATTACK WATCH] %s", line)
    try:
        from app.celery_app import notify_security

        notify_security.delay(f"[{row.severity}] {line}", title, row.severity)
    except Exception as exc:  # noqa: BLE001 - alerting trouble must never break a request
        log.warning("Could not queue attack-watch alert: %s", exc)


# --- Block list (per worker, refreshed from Postgres every 10 s) ----------------

_blocks: dict[str, datetime] = {}
_blocks_loaded = 0.0
_blocks_lock = threading.Lock()


def remember_block(ip: str, until: datetime) -> None:
    with _blocks_lock:
        _blocks[ip] = until


def forget_block(ip: str) -> None:
    with _blocks_lock:
        _blocks.pop(ip, None)


def reset_cache() -> None:
    global _blocks_loaded
    with _blocks_lock:
        _blocks.clear()
        _blocks_loaded = 0.0


def blocked_until(db_factory: Callable[[], "contextmanager"], ip: str) -> Optional[datetime]:
    global _blocks_loaded
    if time.monotonic() - _blocks_loaded > 10:
        try:
            with db_factory() as db:
                rows = db.execute(select(SecurityEvent.source_ip, SecurityEvent.blocked_until).where(
                    SecurityEvent.site_id == HUB, SecurityEvent.blocked_until > _now())).all()
            with _blocks_lock:
                _blocks.clear()
                for r_ip, until in rows:
                    if r_ip:
                        _blocks[r_ip] = max(_aware(until), _blocks.get(r_ip, _aware(until)))
                _blocks_loaded = time.monotonic()
        except Exception as exc:  # noqa: BLE001 - a DB blip must not lock everyone out or in
            log.warning("Block list refresh failed: %s", exc)
    with _blocks_lock:
        until = _blocks.get(ip)
    if until is not None and until > _now():
        return until
    return None


# --- Middleware ----------------------------------------------------------------

def install(app, session_cookie: str, db_dependency) -> None:
    """Adds the watch as the outermost middleware so it also sees CSRF refusals."""
    from fastapi.responses import JSONResponse
    from starlette.concurrency import run_in_threadpool

    @contextmanager
    def db_session() -> Iterator[Session]:
        gen = app.dependency_overrides.get(db_dependency, db_dependency)()
        db = next(gen)
        try:
            yield db
        except Exception as exc:
            try:
                gen.throw(exc)
            except StopIteration:
                pass
            raise
        else:
            try:
                next(gen)
            except StopIteration:
                pass

    app.state.attackwatch_db = db_session

    @app.middleware("http")
    async def attack_watch(request, call_next):
        ip = request.headers.get("x-real-ip")
        path = request.url.path
        if not settings.attack_watch_enabled or not ip or path.startswith(_EXEMPT):
            return await call_next(request)
        until = None if is_allowed(ip) else await run_in_threadpool(blocked_until, db_session, ip)
        if until is not None:
            # Still counted, so the alert shows whether the scan stopped or kept going
            response = JSONResponse({"detail": "Blocked by AEGIS attack watch until "
                                     f"{until.strftime('%H:%M UTC')}. An admin can release {ip} on the Overwatch page."},
                                    status_code=403)
        else:
            response = await call_next(request)
        tripwire = path == TRIPWIRE_PATH
        seen_path = (request.headers.get("x-original-uri") or path) if tripwire else path
        seen_path, _, seen_query = seen_path.partition("?") if tripwire else (seen_path, "", request.url.query)
        status_code = getattr(request.state, "aw_status", None) or response.status_code
        headers = {k.lower(): v for k, v in request.headers.items()}
        kinds = classify(request.method, seen_path, seen_query, headers, status_code,
                         has_session_cookie=bool(request.cookies.get(session_cookie)), tripwire=tripwire)
        if kinds:
            sample = f"{request.method} {seen_path}{'?' + seen_query if seen_query else ''} -> {status_code}"
            await run_in_threadpool(_score, db_session, ip, kinds, sample, headers.get("user-agent"))
        return response


def _score(db_session, ip: str, kinds: list[str], sample: str, ua: Optional[str]) -> None:
    try:
        with db_session() as db:
            row = record_hub(db, ip, kinds, sample, ua)
            if row is not None:
                db.flush()
                queue_alert(row)
    except Exception as exc:  # noqa: BLE001 - scoring must never break the response
        log.warning("Attack watch could not record %s: %s", ip, exc)


def note_login_failure(db_session, ip: Optional[str]) -> None:
    if ip and settings.attack_watch_enabled:
        _score(db_session, ip, ["login_failed"], "POST /api/v1/auth/login -> 401", None)


def note_honeytoken_login(db_session, ip: Optional[str], username: str) -> None:
    if ip:
        _score(db_session, ip, ["honeytoken"], f"login as {username[:40]!r} with the bait password", None)


def event_out(row: SecurityEvent) -> dict:
    blocked = _aware(row.blocked_until)
    return {
        "id": row.id, "site_id": row.site_id, "kind": row.kind, "severity": row.severity,
        "source_ip": row.source_ip, "source_mac": row.source_mac, "source_key": row.source_key,
        "summary": describe(row), "score": row.score, "hits": row.hits, "indicators": row.indicators or {},
        "samples": row.samples or [], "user_agents": row.user_agents or [],
        "first_seen": row.first_seen, "last_seen": row.last_seen, "alerted_at": row.alerted_at,
        "blocked_until": blocked if blocked is not None and blocked > _now() else None,
        "status": row.status,
    }
