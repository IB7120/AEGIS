#!/usr/bin/env sh
# One-command install of the AEGIS hub on a single Docker host.
#
#   ./scripts/setup.sh            build & start everything, create the first admin
#   ./scripts/setup.sh --demo     same, then load sample stores, findings & alerts
#
# Safe to re-run: an existing .env, certificates and admin account are kept.
set -eu
cd "$(dirname "$0")/.."

DEMO=0
[ "${1:-}" = "--demo" ] && DEMO=1
ADMIN_USER="${ADMIN_USER:-admin}"

need() { command -v "$1" >/dev/null 2>&1 || { echo "Missing $1. Install it and re-run." >&2; exit 1; }; }
need docker
need openssl
docker compose version >/dev/null 2>&1 || { echo "Docker Compose v2 is required (docker compose ...)." >&2; exit 1; }

# 1. Secrets. Hex keeps them safe inside URLs like DATABASE_URL without escaping.
PROJECT="${COMPOSE_PROJECT_NAME:-$(basename "$PWD" | tr 'A-Z' 'a-z' | tr -cd 'a-z0-9_-')}"
if [ ! -f .env ] && docker volume inspect "${PROJECT}_pg_data" >/dev/null 2>&1; then
  # Postgres keeps the password it was created with, so new secrets would lock the hub out
  echo "Found database volume ${PROJECT}_pg_data from an earlier install, but no .env." >&2
  echo "Restore the old .env, or delete the old data with: docker compose down -v" >&2
  exit 1
fi
if [ ! -f .env ]; then
  PG_PW=$(openssl rand -hex 24)
  REDIS_PW=$(openssl rand -hex 24)
  SECRET=$(openssl rand -hex 48)
  sed -e "s/change_me_strong_password/${PG_PW}/g" \
      -e "s/change_me_redis_password/${REDIS_PW}/g" \
      -e "s/^SECRET_KEY=.*/SECRET_KEY=${SECRET}/" \
      .env.example > .env
  chmod 600 .env
  echo "Wrote .env with random database, Redis and session secrets."
else
  echo "Keeping existing .env."
fi
mkdir -p secrets

# 2. TLS. The hub never speaks plain HTTP, so it needs a certificate before it starts.
if [ ! -f certs/hub.crt ]; then
  sh scripts/gen-dev-certs.sh "${HUB_DNS:-hub.internal.retail.local}"
else
  echo "Keeping existing certificates in certs/."
  if [ -f certs/ca.key ] && [ ! -f ca/ca.key ]; then
    mkdir -p ca && chmod 700 ca && mv certs/ca.key ca/ca.key
    [ -f certs/ca.srl ] && mv certs/ca.srl ca/ca.srl
    echo "Moved the CA key from certs/ to ca/ (no container mounts ca/)."
  fi
fi

# 3. Build and start. --wait blocks until every healthcheck passes.
docker compose up -d --build --wait

# 4. First admin, only if there's no admin at all. The password is generated,
# printed once, and never written to disk.
CREATED=0
COUNT=$(docker compose exec -T hub-api python -m app.manage admin-count | tr -d '\r')
if [ "$COUNT" = 0 ]; then
  ADMIN_PW=$(openssl rand -base64 18 | tr -d '/+=')
  docker compose exec -T -e DCC_ADMIN_PASSWORD="$ADMIN_PW" hub-api \
    python -m app.manage create-admin "$ADMIN_USER" >/dev/null
  CREATED=1
fi

if [ "$DEMO" = 1 ]; then
  docker compose exec -T hub-api python -m app.manage seed-demo
fi

echo
echo "AEGIS is running at https://localhost:3000"
if [ "$CREATED" = 1 ]; then
  echo "  Username: $ADMIN_USER"
  echo "  Password: $ADMIN_PW   (shown once; copy it now)"
else
  echo "  An admin account already exists; passwords are unchanged."
  echo "  Add another with: docker compose exec hub-api python -m app.manage create-admin <name>"
fi
echo "Your browser will warn about the certificate until you trust certs/ca.crt."
echo "Next, for each store, issue a token and a client certificate:"
echo "  docker compose exec hub-api python -m app.manage create-agent-token STORE-001"
echo "  ./scripts/issue-agent-cert.sh STORE-001"
