"""Admin CLI, run inside the hub container.

  python -m app.manage create-admin <username>        (prompts for a password)
  python -m app.manage create-agent-token <SITE_ID>   (prints the token once)
  python -m app.manage revoke-agent-tokens <SITE_ID>
"""
import getpass
import sys

from sqlalchemy import select, update

from app.auth import create_agent_token, hash_password
from app.database import AdminUser, AgentToken, get_sessionmaker

MIN_PASSWORD_LEN = 14


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    command, arg = argv
    with get_sessionmaker()() as db:
        if command == "create-admin":
            password = getpass.getpass("Password: ")
            if len(password) < MIN_PASSWORD_LEN:
                print(f"Password must be at least {MIN_PASSWORD_LEN} characters.")
                return 1
            if getpass.getpass("Repeat: ") != password:
                print("Passwords don't match.")
                return 1
            if db.scalars(select(AdminUser).where(AdminUser.username == arg)).first():
                print(f"Admin {arg} already exists.")
                return 1
            db.add(AdminUser(username=arg, password_hash=hash_password(password)))
            db.commit()
            print(f"Created admin {arg}.")
        elif command == "create-agent-token":
            token = create_agent_token(db, arg)
            db.commit()
            print(f"AGENT_API_TOKEN for {arg} (shown once, store it in that site's .env):\n{token}")
        elif command == "revoke-agent-tokens":
            result = db.execute(update(AgentToken).where(AgentToken.site_id == arg).values(revoked=True))
            db.commit()
            print(f"Revoked {result.rowcount} token(s) for {arg}.")
        else:
            print(__doc__)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
