"""Agent bearer tokens, admin sessions, roles and TOTP.

Agents: each store gets its own random token. The hub stores only its SHA-256
hash and checks that the token's site matches the site_id in every report, so a
compromised store box can't post observations for other stores.

Admins: username + scrypt-hashed password, plus a TOTP code once enrolled. A
successful login creates a row in admin_sessions and sets an HttpOnly,
SameSite=Strict cookie holding a random token (only its SHA-256 is stored). Logout,
a password change, a role change or disabling the user ends the session at once,
which a signed cookie on its own could not do.
"""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.config import settings
from app.database import AdminSession, AdminUser, AgentToken, get_db

# __Host- makes the browser refuse the cookie unless it is Secure, path / and has no Domain,
# so a sibling subdomain can't plant or overwrite it. Plain HTTP test setups can't use it.
SESSION_COOKIE = "__Host-aegis_session" if settings.cookie_secure else "aegis_session"
_SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 64}
ROLES = ("viewer", "analyst", "admin")

_bearer = HTTPBearer(auto_error=False)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    return dt.replace(tzinfo=timezone.utc) if dt is not None and dt.tzinfo is None else dt


# --- Passwords ---------------------------------------------------------------

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)
    return f"scrypt${salt.hex()}${digest.hex()}"


# Checked against when the username doesn't exist, so a wrong username costs the same scrypt
# run as a wrong password and the response time doesn't reveal which usernames are real
_DUMMY_HASH = hash_password(secrets.token_hex(16))


def verify_password(password: str, stored: Optional[str]) -> bool:
    try:
        scheme, salt_hex, digest_hex = (stored or _DUMMY_HASH).split("$")
    except ValueError:
        return False
    if scheme != "scrypt":
        return False
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), **_SCRYPT)
    return hmac.compare_digest(digest.hex(), digest_hex) and stored is not None


# --- TOTP (RFC 6238: SHA-1, 30 s steps, 6 digits) ------------------------------

def _fernet():
    from cryptography.fernet import Fernet
    key = hashlib.sha256(b"aegis-totp:" + settings.secret_key.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def seal_totp(secret_b32: str) -> str:
    return _fernet().encrypt(secret_b32.encode()).decode()


def open_totp(sealed: str) -> str:
    return _fernet().decrypt(sealed.encode()).decode()


def totp_code(secret_b32: str, counter: int) -> str:
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return f"{(struct.unpack('>I', mac[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def check_totp(user: AdminUser, code: str, now: Optional[float] = None) -> bool:
    """Accepts the current 30-second step and one either side (clock drift). A code that
    already logged someone in can't be used again, even inside its window."""
    if not user.totp_secret or not code or not code.isdigit() or len(code) != 6:
        return False
    secret = open_totp(user.totp_secret)
    step = int((time.time() if now is None else now) // 30)
    for counter in (step - 1, step, step + 1):
        if hmac.compare_digest(totp_code(secret, counter), code):
            if user.totp_last_counter is not None and counter <= user.totp_last_counter:
                return False
            user.totp_last_counter = counter
            return True
    return False


def otpauth_uri(username: str, secret_b32: str) -> str:
    from urllib.parse import quote
    return (f"otpauth://totp/AEGIS:{quote(username)}?secret={secret_b32}"
            f"&issuer=AEGIS&algorithm=SHA1&digits=6&period=30")


# --- Admin sessions ----------------------------------------------------------

def _sha256(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def issue_session(db: Session, username: str, client_ip: Optional[str] = None,
                  user_agent: Optional[str] = None) -> str:
    """Creates the session row and returns the cookie value (shown to nobody else)."""
    token = secrets.token_urlsafe(32)
    now = _now()
    db.add(AdminSession(token_sha256=_sha256(token), username=username, created_at=now, last_seen_at=now,
                        expires_at=now + timedelta(minutes=settings.session_ttl_minutes),
                        client_ip=client_ip, user_agent=(user_agent or "")[:255] or None))
    return token


def revoke_session(db: Session, token: str) -> None:
    if token:
        db.execute(update(AdminSession).where(AdminSession.token_sha256 == _sha256(token),
                                              AdminSession.revoked_at.is_(None)).values(revoked_at=_now()))


def revoke_user_sessions(db: Session, username: str) -> int:
    return db.execute(update(AdminSession).where(AdminSession.username == username,
                                                 AdminSession.revoked_at.is_(None))
                      .values(revoked_at=_now())).rowcount


def read_session(db: Session, token: str) -> Optional[AdminSession]:
    if not token:
        return None
    row = db.scalars(select(AdminSession).where(AdminSession.token_sha256 == _sha256(token))).one_or_none()
    now = _now()
    if row is None or row.revoked_at is not None or _aware(row.expires_at) <= now:
        return None
    last = _aware(row.last_seen_at)
    if now - last > timedelta(minutes=settings.session_idle_minutes):
        row.revoked_at = now
        return None
    # Once a minute is enough for the idle clock, and spares a write per request
    if now - last > timedelta(seconds=60):
        row.last_seen_at = now
    return row


def require_admin(request: Request, db: Session = Depends(get_db)) -> AdminUser:
    """Any signed-in user (viewer and up). Named for history: every dashboard read uses it."""
    session = read_session(db, request.cookies.get(SESSION_COOKIE, ""))
    if session is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Login required")
    user = db.scalars(select(AdminUser).where(AdminUser.username == session.username)).one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Login required")
    return user


def require_role(minimum: str):
    """Dependency factory: the signed-in user must hold `minimum` or a higher role."""
    need = ROLES.index(minimum)

    def check(user: AdminUser = Depends(require_admin)) -> AdminUser:
        have = ROLES.index(user.role) if user.role in ROLES else -1
        if have < need:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"This needs the {minimum} role; you are {user.role}")
        return user
    return check


require_analyst = require_role("analyst")
require_full_admin = require_role("admin")


# --- Agent tokens ------------------------------------------------------------

def create_agent_token(db: Session, site_id: str) -> str:
    """Returns the plaintext token once. Only its hash is kept."""
    token = secrets.token_urlsafe(32)
    db.add(AgentToken(site_id=site_id, token_sha256=_sha256(token)))
    return token


def require_agent(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> AgentToken:
    if creds is None or creds.scheme.lower() != "bearer":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Agent token required")
    row = db.scalars(
        select(AgentToken).where(AgentToken.token_sha256 == _sha256(creds.credentials))
    ).one_or_none()
    if row is None or row.revoked:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid agent token")
    # Every report from a store used to rewrite this one row, so a store's reports
    # queued behind each other on its row lock. Once a minute is enough to see a dead agent.
    now = _now()
    last = _aware(row.last_used_at)
    if last is None or now - last > timedelta(seconds=60):
        row.last_used_at = now
    return row
