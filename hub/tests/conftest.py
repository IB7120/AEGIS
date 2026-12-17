"""Shared fixtures: an in-memory database, a logged-in admin and a store agent token."""
import os

os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")
os.environ.setdefault("SECRET_KEY", "test-secret-key-that-is-at-least-32-characters")
os.environ.setdefault("COOKIE_SECURE", "false")

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth import create_agent_token, hash_password
from app.database import AdminUser, Base, get_db
from app.main import app

ADMIN_USER = "secops"
ADMIN_PASS = "correct horse battery staple"


@pytest.fixture(autouse=True)
def _attackwatch_clean(monkeypatch):
    """The block list is cached per process; no test may inherit another's blocks. Alerts
    would try to reach Redis, which the unit tests don't run."""
    from app import attackwatch
    attackwatch.reset_cache()
    sent = []
    monkeypatch.setattr(attackwatch, "queue_alert", lambda row: sent.append(attackwatch.describe(row)))
    attackwatch.sent_alerts = sent
    yield
    attackwatch.reset_cache()


@pytest.fixture()
def session_factory():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine, expire_on_commit=False)
    engine.dispose()       # otherwise every test leaks an open SQLite connection


@pytest.fixture()
def client(session_factory):
    def override_db():
        db = session_factory()
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    with session_factory() as db:
        db.add(AdminUser(username=ADMIN_USER, password_hash=hash_password(ADMIN_PASS)))
        db.commit()
    with TestClient(app) as c:
        # The dashboard sends this on every write; the hub refuses writes without it (CSRF guard)
        c.headers["X-Requested-With"] = "aegis"
        c.session_factory = session_factory
        yield c
    app.dependency_overrides.clear()


@pytest.fixture()
def agent_token(session_factory):
    """Token for STORE-001."""
    with session_factory() as db:
        token = create_agent_token(db, "STORE-001")
        db.commit()
    return token


@pytest.fixture()
def admin(client):
    resp = client.post("/api/v1/auth/login", json={"username": ADMIN_USER, "password": ADMIN_PASS})
    assert resp.status_code == 200
    return client
