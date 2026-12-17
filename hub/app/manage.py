"""Admin CLI, run inside the hub container.

  python -m app.manage create-admin <username> [viewer|analyst|admin]   (prompts for a password)
  python -m app.manage set-password <username>        (ends that user's sessions)
  python -m app.manage set-role <username> <viewer|analyst|admin>
  python -m app.manage enable-mfa <username>          (prints the TOTP secret and QR link once)
  python -m app.manage disable-mfa <username>
  python -m app.manage disable-admin <username>       (blocks login and ends every session)
  python -m app.manage revoke-sessions <username>     (signs the user out everywhere)
  python -m app.manage create-agent-token <SITE_ID>   (prints the token once)
  python -m app.manage revoke-agent-tokens <SITE_ID>
  python -m app.manage seed-demo                       (sample stores, findings & alerts)
  python -m app.manage clear-demo
  python -m app.manage admin-count                     (used by setup.sh)
  python -m app.manage verify-audit                    (checks the audit log's hash chain)
  python -m app.manage check-llm                       (one test call to Gemini; run in celery-worker, hub-api has no internet)

create-admin reads the password from DCC_ADMIN_PASSWORD if set (used by setup.sh),
otherwise it prompts.
"""
import getpass
import os
import sys

from sqlalchemy import select, update

from app.auth import (ROLES, create_agent_token, hash_password, new_totp_secret, otpauth_uri,
                      revoke_user_sessions, seal_totp)
from app.database import AdminUser, AgentToken, audit, get_sessionmaker

MIN_PASSWORD_LEN = 14


def main(argv: list[str]) -> int:
    if argv == ["check-llm"]:
        from app.ai_advisor.advisor import SydneyAIAdvisor
        try:
            print(SydneyAIAdvisor().check())
        except Exception as exc:  # noqa: BLE001
            print(f"LLM check failed: {exc}")
            return 1
        return 0
    if argv == ["verify-audit"]:
        from app.database import verify_audit_chain
        with get_sessionmaker()() as db:
            checked, bad = verify_audit_chain(db)
        if bad is None:
            print(f"Audit log intact: {checked} events, hash chain unbroken.")
            return 0
        print(f"AUDIT LOG TAMPERED: the chain breaks at event id {bad} (row {checked}). "
              "That row, or one before it, was changed or deleted.")
        return 3
    if argv == ["admin-count"]:
        with get_sessionmaker()() as db:
            print(len(db.scalars(select(AdminUser.id)).all()))
        return 0
    if argv[:1] in (["seed-demo"], ["clear-demo"]) and len(argv) == 1:
        from app import demo
        with get_sessionmaker()() as db:
            print((demo.seed if argv[0] == "seed-demo" else demo.clear)(db))
        return 0
    if len(argv) == 3 and argv[0] in ("create-admin", "set-role"):
        if argv[2] not in ROLES:
            print(f"Role must be one of: {', '.join(ROLES)}")
            return 2
    elif len(argv) != 2:
        print(__doc__)
        return 2
    command, arg = argv[0], argv[1]
    with get_sessionmaker()() as db:
        user = db.scalars(select(AdminUser).where(AdminUser.username == arg)).first()
        if command in ("set-password", "set-role", "enable-mfa", "disable-mfa", "disable-admin",
                       "revoke-sessions") and user is None:
            print(f"No admin called {arg}.")
            return 1
        if command == "create-admin":
            password = _read_password()
            if password is None:
                return 1
            if user is not None:
                print(f"Admin {arg} already exists.")
                return 1
            role = argv[2] if len(argv) == 3 else "admin"
            db.add(AdminUser(username=arg, password_hash=hash_password(password), role=role))
            audit(db, "cli", "admin_created", target=arg, role=role)
            db.commit()
            print(f"Created {role} {arg}.")
        elif command == "set-password":
            password = _read_password()
            if password is None:
                return 1
            user.password_hash = hash_password(password)
            ended = revoke_user_sessions(db, arg)
            audit(db, "cli", "admin_password_set", target=arg, sessions_ended=ended)
            db.commit()
            print(f"Password changed for {arg}; ended {ended} session(s).")
        elif command == "set-role":
            if len(argv) != 3:
                print(__doc__)
                return 2
            old, user.role = user.role, argv[2]
            ended = revoke_user_sessions(db, arg)
            audit(db, "cli", "admin_role_set", target=arg, old=old, new=user.role, sessions_ended=ended)
            db.commit()
            print(f"{arg} is now {user.role}; ended {ended} session(s).")
        elif command == "enable-mfa":
            secret = new_totp_secret()
            user.totp_secret, user.totp_last_counter = seal_totp(secret), None
            ended = revoke_user_sessions(db, arg)
            audit(db, "cli", "admin_mfa_enabled", target=arg, sessions_ended=ended)
            db.commit()
            print(f"TOTP enabled for {arg}. Add it to an authenticator app now; it isn't shown again.")
            print(f"  Secret: {secret}")
            print(f"  Link:   {otpauth_uri(arg, secret)}")
        elif command == "disable-mfa":
            user.totp_secret, user.totp_last_counter = None, None
            audit(db, "cli", "admin_mfa_disabled", target=arg)
            db.commit()
            print(f"TOTP removed for {arg}.")
        elif command == "disable-admin":
            user.is_active = False
            ended = revoke_user_sessions(db, arg)
            audit(db, "cli", "admin_disabled", target=arg, sessions_ended=ended)
            db.commit()
            print(f"{arg} can no longer log in; ended {ended} session(s).")
        elif command == "revoke-sessions":
            ended = revoke_user_sessions(db, arg)
            audit(db, "cli", "admin_sessions_revoked", target=arg, count=ended)
            db.commit()
            print(f"Ended {ended} session(s) for {arg}.")
        elif command == "create-agent-token":
            token = create_agent_token(db, arg)
            audit(db, "cli", "agent_token_created", target=arg)
            db.commit()
            print(f"AGENT_API_TOKEN for {arg} (shown once, store it in that site's .env):\n{token}")
        elif command == "revoke-agent-tokens":
            result = db.execute(update(AgentToken).where(AgentToken.site_id == arg).values(revoked=True))
            audit(db, "cli", "agent_tokens_revoked", target=arg, count=result.rowcount)
            db.commit()
            print(f"Revoked {result.rowcount} token(s) for {arg}.")
        else:
            print(__doc__)
            return 2
    return 0


def _read_password() -> str | None:
    password = os.environ.get("DCC_ADMIN_PASSWORD") or getpass.getpass("Password: ")
    if len(password) < MIN_PASSWORD_LEN:
        print(f"Password must be at least {MIN_PASSWORD_LEN} characters.")
        return None
    if "DCC_ADMIN_PASSWORD" not in os.environ and getpass.getpass("Repeat: ") != password:
        print("Passwords don't match.")
        return None
    return password


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
