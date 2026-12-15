"""Admin CLI, run inside the hub container.

  python -m app.manage create-admin <username>        (prompts for a password)
  python -m app.manage create-agent-token <SITE_ID>   (prints the token once)
  python -m app.manage revoke-agent-tokens <SITE_ID>
  python -m app.manage seed-demo                       (sample stores, findings & alerts)
  python -m app.manage clear-demo
  python -m app.manage admin-count                     (used by setup.sh)
  python -m app.manage check-llm                       (one test call to the configured Gemini endpoint)

create-admin reads the password from DCC_ADMIN_PASSWORD if set (used by setup.sh),
otherwise it prompts.
"""
import getpass
import os
import sys

from sqlalchemy import select, update

from app.auth import create_agent_token, hash_password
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
    if argv == ["admin-count"]:
        with get_sessionmaker()() as db:
            print(len(db.scalars(select(AdminUser.id)).all()))
        return 0
    if argv[:1] in (["seed-demo"], ["clear-demo"]) and len(argv) == 1:
        from app import demo
        with get_sessionmaker()() as db:
            print((demo.seed if argv[0] == "seed-demo" else demo.clear)(db))
        return 0
    if len(argv) != 2:
        print(__doc__)
        return 2
    command, arg = argv
    with get_sessionmaker()() as db:
        if command == "create-admin":
            password = os.environ.get("DCC_ADMIN_PASSWORD") or getpass.getpass("Password: ")
            if len(password) < MIN_PASSWORD_LEN:
                print(f"Password must be at least {MIN_PASSWORD_LEN} characters.")
                return 1
            if "DCC_ADMIN_PASSWORD" not in os.environ and getpass.getpass("Repeat: ") != password:
                print("Passwords don't match.")
                return 1
            if db.scalars(select(AdminUser).where(AdminUser.username == arg)).first():
                print(f"Admin {arg} already exists.")
                return 1
            db.add(AdminUser(username=arg, password_hash=hash_password(password)))
            audit(db, "cli", "admin_created", target=arg)
            db.commit()
            print(f"Created admin {arg}.")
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


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
