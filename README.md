# AEGIS

AEGIS watches a retail network of one head office & 120+ stores. A small agent in each store listens to ARP, DHCP & mDNS traffic and reports every device it sees to a central hub. New devices land in a default-deny queue until an admin approves them. Approved Linux servers get a read-only SSH inventory each night, and the hub matches their packages against OSV, NVD, CISA KEV & FIRST EPSS data to raise fleet-wide alerts.

## Quick start (single host, about 5 minutes)

You need Docker with Compose v2 and `openssl`.

```sh
git clone https://github.com/IB7120/AEGIS.git && cd AEGIS
./scripts/setup.sh --demo
```

The script does four things:

1. Writes `.env` from `.env.example` with random Postgres, Redis & session secrets (hex, 24 to 48 bytes each).
2. Creates a private CA & hub certificate in `certs/` with `scripts/gen-dev-certs.sh`.
3. Builds & starts 6 containers and waits until every healthcheck passes.
4. Creates the first admin and prints its password once. It's never written to disk.

Open https://localhost:3000 and sign in. The browser warns about the certificate until you trust `certs/ca.crt`. `--demo` loads 4 sample sites (all IDs start with `DEMO-`) so the dashboard has data before the first real scan. Remove them with `docker compose exec hub-api python -m app.manage clear-demo`.

Re-running `setup.sh` is safe. It keeps `.env`, the certificates & existing admins.

## What runs where

| Container | Job |
|---|---|
| `postgres` | Assets, findings, alerts, advisories, tokens (Postgres 16) |
| `redis` | Celery broker, plus short-lived LLM proxy context (1 hour TTL) |
| `hub-api` | FastAPI on HTTPS port 8443. Runs `alembic upgrade head` on start |
| `celery-worker` | Threat-intel refresh, scans, matching, alerts, AI remediation |
| `celery-beat` | Schedule: full cycle 01:00, KEV refresh every 2 hours 07:20 to 19:20, digest 07:00 (Australia/Sydney) |
| `frontend` | React dashboard behind nginx on HTTPS port 3000; proxies `/api/` to the hub and verifies its certificate |
| `site-agent` | One per store, from `docker-compose.agent.yml`. Needs `NET_RAW` only |

## Adding a store

On the hub, issue a token for the store. It's shown once & stored only as a SHA-256 hash.

```sh
docker compose exec hub-api python -m app.manage create-agent-token STORE-001
```

On the store's Docker host, copy the repo's `site-agent/`, `docker-compose.agent.yml` & `certs/ca.crt`, then set these in `.env`:

```sh
SITE_ID=STORE-001
HUB_API_URL=https://<hub-dns-name>:8443
AGENT_API_TOKEN=<token from above>
CAPTURE_INTERFACE=eth0
```

Start it with `docker compose -f docker-compose.agent.yml up -d --build`. A token only works for its own `site_id`; a report for another store gets a 403. Revoke a store with `python -m app.manage revoke-agent-tokens STORE-001`.

The hub certificate must name the DNS name the agents use. Pass it when creating certs, for example `HUB_DNS=hub.example.internal ./scripts/setup.sh`, or issue `certs/hub.crt` from your own internal CA.

## Credentialed scans (Vault)

Scans read SSH keys from HashiCorp Vault KV v2 at `secret/cyber-consultant/<zone>/ssh-readonly`, with fields `username`, `private_key` & `known_hosts`. The zones are `head-office-servers`, `store-routers` & `pos-boh`. Host keys come from `known_hosts`; an unknown host key is rejected, never trusted on first use. The scan runs 3 fixed commands (`dpkg-query`, `rpm -qa`, `cat /etc/os-release`) and nothing else.

Set `VAULT_ADDR` and either `VAULT_ROLE_ID` + `VAULT_SECRET_ID` (AppRole, preferred) or `VAULT_TOKEN` in `.env`. Without Vault the hub still runs; scans record an error on each asset & passive discovery keeps working.

## Alerts

Set any of `TEAMS_WEBHOOK_URL`, `SLACK_WEBHOOK_URL`, `PAGERDUTY_ROUTING_KEY` and the `SMTP_*` settings. Teams needs a Workflows "When a Teams webhook request is received" URL; Microsoft retired the old Office 365 connector webhooks in 2026. A rescan only notifies on a new, reopened or escalated alert, or a CVE newly added to KEV, so nobody gets paged twice for the same issue.

Unfixed distro issues alert only at `ALERT_UNFIXED_MIN_PRIORITY` (default `high`) or when in KEV. On a stock Ubuntu 24.04 host, real OSV data produced 3,007 unfixed findings, 2,421 of them rated negligible, low or medium; without this filter each would be an alert.

## Optional AI remediation

Off by default. Set `LLM_PROJECT`, `LLM_MODEL` (a Gemini model listed for `australia-southeast1`) and put a service-account key with `roles/aiplatform.user` in `secrets/`, then point `GOOGLE_APPLICATION_CREDENTIALS` at `/secrets/<file>.json`. Only role, OS release, package, version & CVE leave the network; MACs, IPs, hostnames & store IDs are stripped and a final check blocks the request if any remain.

## PCI DSS 11.3.1.2 report

`GET /api/v1/compliance/pci-exception-log` exports a CSV with a "PCI 11.3.1.2 Status" column. Only `EXCEPTION` rows are real exceptions: devices that can't accept credentials, such as printers. `GAP` rows are in-scope systems that accept credentials but have no successful authenticated scan; fix those, an assessor won't accept them as exceptions. The other values are `OUT OF SCOPE` (BYOD), `EXCLUDED BY POLICY` (needs a documented compensating control) and `UNCLASSIFIED` (approve & classify first).

## Audit trail & login lockout

Every login, failed login, bulk approval, alert status change, PCI export and agent token change is written to the `audit_events` table. Read it at `GET /api/v1/audit` (admin only). Five failed logins for one username inside 15 minutes lock that username for 15 minutes; a successful login resets the count. The count lives in Postgres, so all 4 API workers enforce the same limit.

## Development

```sh
cd hub && pip install -r requirements.txt && pytest -q          # hub tests (SQLite)
cd site-agent && pip install -r requirements.txt pytest && pytest -q
cd frontend && npm ci && npm run dev                            # proxies /api to https://localhost:8443
```

CI (`.github/workflows/ci.yml`) runs the hub, agent & frontend checks, verifies the Alembic migrations match the models on Postgres 16, and builds all 3 images.
