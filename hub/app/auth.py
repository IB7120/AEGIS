"""Agent bearer tokens and admin session cookies.

Agents: each store gets its own random token. The hub stores only its SHA-256
hash and checks that the token's site matches the site_id in every report, so a
compromised store box can't post observations for other stores.

Admins: username + scrypt-hashed password. A successful login sets an
HttpOnly, SameSite=Strict cookie holding an HMAC-signed, expiring session.
"""
import base64
import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import AdminUser, AgentToken, get_db

SESSION_COOKIE = "dcc_session"
_SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 64}

_bearer = HTTPBearer(auto_error=False)


# --- Passwords ---------------------------------------------------------------

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt_hex, digest_hex = stored.split("$")
    except ValueError:
        return False
    if scheme != "scrypt":
        return False
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), **_SCRYPT)
    return hmac.compare_digest(digest.hex(), digest_hex)


# --- Admin sessions ----------------------------------------------------------

def _sign(payload: bytes) -> str:
    return hmac.new(settings.secret_key.encode(), payload, hashlib.sha256).hexdigest()


def issue_session(username: str) -> str:
    body = json.dumps({"u": username, "exp": int(time.time()) + settings.session_ttl_minutes * 60})
    encoded = base64.urlsafe_b64encode(body.encode()).decode()
    return f"{encoded}.{_sign(encoded.encode())}"


def read_session(token: str) -> str | None:
    try:
        encoded, sig = token.rsplit(".", 1)
    except ValueError:
        return None
    if not hmac.compare_digest(sig, _sign(encoded.encode())):
        return None
    try:
        body = json.loads(base64.urlsafe_b64decode(encoded.encode()))
    except (ValueError, json.JSONDecodeError):
        return None
    if body.get("exp", 0) < time.time():
        return None
    return body.get("u")


def require_admin(request: Request, db: Session = Depends(get_db)) -> AdminUser:
    username = read_session(request.cookies.get(SESSION_COOKIE, ""))
    if not username:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Login required")
    user = db.scalars(select(AdminUser).where(AdminUser.username == username)).one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Login required")
    return user


# --- Agent tokens ------------------------------------------------------------

def _sha256(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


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
    now = datetime.now(timezone.utc)
    last = row.last_used_at
    if last is not None and last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    if last is None or now - last > timedelta(seconds=60):
        row.last_used_at = now
    return row
