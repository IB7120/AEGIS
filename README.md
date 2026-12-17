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

Open https://localhost:3000 and sign in. The browser warns about the certificate until you trust `certs/ca.crt`. `--demo` loads 4 sample sites (all site IDs start with `DEMO-`) with real, public Ubuntu CVEs, so the dashboard has data before the first real scan and AI remediation, if configured, works on it too. Remove them with `docker compose exec hub-api python -m app.manage clear-demo`.

**On Windows**, run the script from Git Bash with Docker Desktop running. `.gitattributes` keeps the scripts in Linux line endings. If you cloned before that file existed, refresh your checkout once with `git rm -r -q --cached . && git reset -q --hard`.

Re-running `setup.sh` is safe. It keeps `.env`, the certificates & existing admins.

## What runs where

| Container | Job |
|---|---|
| `postgres` | Assets, findings, alerts, advisories, tokens (Postgres 16) |
| `redis` | Celery broker, plus short-lived LLM proxy context (1 hour TTL) |
| `hub-api` | FastAPI over HTTPS, reachable only inside the Docker network. Runs `alembic upgrade head` on start. No nmap in this image |
| `celery-worker` | Threat-intel refresh, scans, matching, alerts, AI remediation. The nightly cycle runs one scan task per store, 4 stores at a time; evaluate starts once every store has finished |
| `celery-beat` | Holds no API keys. Schedule: full cycle 01:00, KEV refresh every 2 hours 07:20 to 19:20, digest 07:00 (Australia/Sydney) |
| `frontend` | nginx: the React dashboard on port 3000, and the store-agent gateway on 8443 that checks client certificates |
| `site-agent` | One per store, from `docker-compose.agent.yml`. Needs `NET_RAW` only |

### Container hardening

- Three Docker networks: `edge` (nginx & hub-api), `data` (Postgres, Redis & the hub containers; no route out) and `egress` (the worker's way to the feeds, Meraki, Gemini & store networks). nginx can't open a connection to Postgres or Redis.
- Every container runs with `cap_drop: ALL` & `no-new-privileges`; Postgres & Redis get back only the 3 to 5 capabilities their entrypoints need to drop to their own users. The hub containers & nginx have read-only root filesystems with a 64 MB `/tmp`. nginx runs as uid 101.
- Only `ca.crt`, `hub.crt` & `hub.key` are mounted into containers. The CA private key lives in `ca/ca.key`, which nothing mounts; older installs have it moved there by `setup.sh` or `issue-agent-cert.sh`. Back it up offline.
- Redis refuses `CONFIG`, `DEBUG` & `MODULE`, so its password alone can't write files or load code.
- nginx sends a strict Content-Security-Policy (no script from anywhere but the dashboard's own origin), HSTS, `frame-ancestors 'none'`, nosniff & `Referrer-Policy: no-referrer`, hides its version, & rate-limits login to 10 a minute per IP. The dashboard port no longer forwards agent reports; only the agent port does.
- Set `AEGIS_BIND` in `.env` to the management interface's IP so ports 3000 & 8443 don't listen on every network the host is on.

## Adding a store

Each store needs 2 things from the hub: a token and a client certificate. On the hub host:

```sh
docker compose exec hub-api python -m app.manage create-agent-token STORE-001
./scripts/issue-agent-cert.sh STORE-001
```

The token is shown once & stored only as a SHA-256 hash. The script writes `certs/agents/STORE-001/` with `ca.crt`, `agent.crt` & `agent.key`; the certificate's CN is the site ID and it's valid for 397 days.

On the store's Docker host, put `site-agent/` and `docker-compose.agent.yml` next to a `certs/` folder holding those 3 files, then set these in `.env`:

```sh
SITE_ID=STORE-001
HUB_API_URL=https://<hub-dns-name>:8443
AGENT_API_TOKEN=<token from above>
CAPTURE_INTERFACE=eth0
```

Start it with `docker compose -f docker-compose.agent.yml up -d --build`.

Agents talk to nginx on port 8443, not to the hub directly; the hub has no published port. nginx checks the client certificate against the AEGIS CA and only forwards `/api/v1/ingest/passive` & `/api/v1/health`. With `AGENT_MTLS_REQUIRED=true` (the default in `.env.example`) the hub refuses a report unless the token, the certificate's CN and the report's `site_id` all name the same store. In testing: right certificate 200, another store's certificate 403, no certificate 403, a certificate from another CA rejected at the TLS handshake.

To cut a store off, revoke its token with `python -m app.manage revoke-agent-tokens STORE-001`. The certificate alone gets nowhere without a live token.

The hub certificate must name the DNS name the agents use. Pass it when creating certs, for example `HUB_DNS=hub.example.internal ./scripts/setup.sh`, or issue `certs/hub.crt` from your own internal CA.

## Credentialed scans (Vault)

Every approved server, POS back-of-house box, workstation & router gets one read-only check a night. The protocol depends on the device:

| Device | How it's read | Vault path (KV v2, mount `secret`) | Fields |
|---|---|---|---|
| Linux | SSH, 3 fixed commands (`dpkg-query`, `rpm -qa`, `cat /etc/os-release`) | `cyber-consultant/<zone>/ssh-readonly` | `username`, `private_key`, `known_hosts` |
| Windows (WinRM HTTPS on 5986 answers) | One fixed PowerShell line that reads the OS build from the registry | `cyber-consultant/<zone>/winrm-readonly` | `username`, `password` |
| Store routers & firewalls | SNMPv3 authPriv, 4 fixed GETs (no WALK, no SET) | `cyber-consultant/store-routers/snmpv3-readonly` | `username`, `auth_key`, `priv_key`, optional `auth_protocol` (SHA256), `priv_protocol` (AES128) |

Zones are `head-office-servers`, `store-routers`, `pos-boh` & `workstations`. SSH host keys come from `known_hosts`, and an unknown key is rejected rather than trusted on first use. WinRM validates the host's certificate; set `WINRM_CA_BUNDLE` if your CA isn't in the system store.

Set `VAULT_ADDR` and either `VAULT_ROLE_ID` + `VAULT_SECRET_ID` (AppRole, preferred) or `VAULT_TOKEN` in `.env`. Without Vault the hub still runs; scans record an error on each asset & passive discovery keeps working.

**Linux** packages are matched against OSV.dev's Ubuntu, Debian & Red Hat advisories with dpkg & rpm version rules.

**Windows** is matched by OS build. Microsoft's Security Update Guide (api.msrc.microsoft.com) lists, for each CVE & Windows version, the build that fixes it (for example 19045.7943 for Windows 10 22H2 in December 2026). Updates are cumulative, so a machine below that build is missing the fix. The hub loads the last `MSRC_MONTHS` (default 12) of monthly documents for the Windows versions in the fleet. Machines enrolled in hotpatching run their own build line and can show findings until their next baseline update.

**Routers**: the SNMP answers become CPEs (Cisco IOS & IOS XE, Juniper Junos, FortiOS, MikroTik RouterOS) and go through NVD matching like Nmap's service CPEs.

## Alerts

Set any of `TEAMS_WEBHOOK_URL`, `SLACK_WEBHOOK_URL`, `PAGERDUTY_ROUTING_KEY` and the `SMTP_*` settings. Teams needs a Workflows "When a Teams webhook request is received" URL; Microsoft retired the old Office 365 connector webhooks in 2026. A rescan only notifies on a new, reopened or escalated alert, or a CVE newly added to KEV, so nobody gets paged twice for the same issue.

Unfixed distro issues alert only at `ALERT_UNFIXED_MIN_PRIORITY` (default `high`) or when in KEV. On a stock Ubuntu 24.04 host, real OSV data produced 3,007 unfixed findings, 2,421 of them rated negligible, low or medium; without this filter each would be an alert.

## Optional AI remediation

Off by default. Two providers, picked with `LLM_PROVIDER` in `.env`:

| | `vertex` (default) | `aistudio` |
|---|---|---|
| Endpoint | `australia-southeast1-aiplatform.googleapis.com` | `generativelanguage.googleapis.com` |
| Where prompts are processed | Sydney | Not pinned to a region |
| Sign-in | Service-account key with `roles/aiplatform.user` in `secrets/`, path in `GOOGLE_APPLICATION_CREDENTIALS` | `GEMINI_API_KEY` from AI Studio |
| Also needs | `LLM_PROJECT` & a Cloud Billing account | Nothing; free tier works |
| Default model | `gemini-3.5-flash` | `gemini-3.8-flash` |

Use `vertex` for production. `aistudio` is a stopgap: on a key with no Cloud Billing account, Google's Gemini API terms let it use prompts to improve its products & let human reviewers read them. Switching is one line in `.env` & `docker compose up -d`; `docker compose exec celery-worker python -m app.manage check-llm` confirms the result. Run it in `celery-worker`, the container that makes the real calls; `hub-api` has no outbound network, so the check times out there.

Either way, only role, OS release, package, version & CVE leave the network; MACs, IPs, hostnames & store IDs are stripped and a final check blocks the request if any remain.

## Cisco Meraki firmware and quarantine

Set `MERAKI_API_KEY` and `MERAKI_ORG_ID` in `.env`. At the start of each intel refresh the hub reads
every Meraki device in the organisation (`GET /organizations/{org}/devices`), turns its firmware string
into a CPE (`wireless-29-5-1` becomes `cpe:2.3:o:cisco:meraki_mr_firmware:29.5.1`) and stores it as an
approved asset at the site its network maps to. NVD ranges for those CPEs are fetched in the same run,
so MX, MS and MR firmware is matched like any other device. Meraki gear is never nmap- or SSH-scanned.

Quarantine works on client devices, not on the Meraki gear itself. Every 2 minutes the hub looks
for two kinds of device: an unapproved device on a business VLAN (`QUARANTINE_ROGUE_VLANS`), and an
approved device with an open CISA KEV finding. What happens next depends on `QUARANTINE_AUTO_MODE`:

| Mode | What it does |
|---|---|
| `off` | Files a request on the **Quarantine** page; nothing happens until an admin approves |
| `dry_run` (default) | Records "would have blocked" and alerts; nothing is sent to Meraki |
| `live` | Calls `PUT /networks/{net}/clients/{mac}/policy` straight away and pages via Teams/Slack/PagerDuty |

In every mode, payment terminals, POS back-of-house boxes, head office servers, printers, Meraki gear and
any MAC in `QUARANTINE_PROTECTED_MACS` are never blocked automatically. They get a request that waits for an
admin, plus an urgent alert. After 2 automatic blocks at one store or 10 across the fleet in 24 hours, the
rest fall back to approval, because a burst like that usually means a bad rule. Unapproved phones go to
`MERAKI_GUEST_GROUP_POLICY_ID` when set; everything else gets `MERAKI_QUARANTINE_GROUP_POLICY_ID` or
`Blocked`. **Release** on the Quarantine page sets the policy back to `Normal`, and AEGIS won't block a
released or rejected device again for the same reason. An admin can still request a block from a
device's store page. Every request, block, decision and release goes to the audit log. Sites starting
`DEMO-` never call Meraki.

Run a week in `dry_run` and read the "would have blocked" list before switching to `live`.

Before relying on it at a real store, approve one request against a test client and check the client's
policy in the Meraki dashboard. Client policies apply where the MX or MR sees the client; a device on
an MS-only network with no MX in its path isn't stopped by them.

AEGIS doesn't push firmware or patches. Fixes stay with the vendor tools or the RMM (NinjaOne).

## PCI DSS 11.3.1.2 report

`GET /api/v1/compliance/pci-exception-log` exports a CSV with a "PCI 11.3.1.2 Status" column. Only `EXCEPTION` rows are real exceptions: devices that can't accept credentials, such as printers. `GAP` rows are in-scope systems that accept credentials but have no successful authenticated scan; fix those, an assessor won't accept them as exceptions. The other values are `OUT OF SCOPE` (BYOD), `EXCLUDED BY POLICY` (needs a documented compensating control) and `UNCLASSIFIED` (approve & classify first).

## Audit trail & login lockout

Every login, failed login, bulk approval, alert status change, PCI export, agent token change & admin account change is written to the `audit_events` table. Read it at `GET /api/v1/audit` (admin role only).

### Sign-in

- **Sessions live in Postgres.** The cookie (`__Host-aegis_session`, HttpOnly, Secure, SameSite=Strict) holds a random token; the hub stores only its SHA-256. Logging out, changing a password or role, or disabling a user ends that session for real, so a copied cookie stops working. Sessions end after `SESSION_TTL_MINUTES` (480) or `SESSION_IDLE_MINUTES` (60) unused.
- **Authenticator codes (TOTP).** `python -m app.manage enable-mfa <user>` prints a secret & an `otpauth://` link for any authenticator app. After that the login page asks for the 6-digit code, & a code can't be used twice. `REQUIRE_MFA=true` refuses anyone not enrolled. Secrets are stored encrypted with a key derived from `SECRET_KEY`.
- **Lockout.** 5 failures for one username from one IP lock that pair for 15 minutes; 25 for one username from anywhere lock the username; 20 from one IP across usernames lock that IP. An attacker can no longer keep the real admin locked out from their own address. nginx also allows 10 login attempts a minute per IP. A wrong username takes as long to refuse as a wrong password.
- **Roles.** `viewer` reads everything. `analyst` also approves devices, sets alert status, requests quarantine, refreshes news & exports the PCI list. `admin` also approves, rejects & releases quarantine & reads the audit log. Existing accounts are `admin`. Set with `create-admin <user> <role>` or `set-role <user> <role>`.
- **CSRF guard.** Every write must carry `X-Requested-With: aegis` (the dashboard adds it) & any `Origin` must match the hub's host. API docs (`/docs`, `/openapi.json`) are switched off.

Account commands: `set-password`, `set-role`, `enable-mfa`, `disable-mfa`, `disable-admin`, `revoke-sessions`, all `python -m app.manage <command> <username>`.

## Attack watch

Built against the playbooks in [ARTEX](https://github.com/BaaRai/ARTEX), an open-source team of LLM agents that runs ffuf, nuclei, bbot, curl & a headless browser against a target. A person using the dashboard leaves none of the marks those tools leave, so AEGIS counts them.

- **Tripwire paths.** The dashboard uses hash routes (`#/alerts`), so a browser only ever asks nginx for `/`, `/index.html` & `/assets/*`. Every other path goes to the hub's tripwire & answers 404. Paths from scanner wordlists (`/.env`, `/.git/config`, `/swagger.json`, `/graphql`, `/mcp`, `/v1/chat/completions`, `/wp-admin`, backups) score 10 points; any other guess scores 1.
- **API behaviour.** Unknown `/api/` routes, 405 method swaps, 422 fuzzed input, writes without the dashboard's header, injection strings (`../`, `$ne`, `' or 1=1`, `${jndi:`, OAST callback domains), bearer tokens on dashboard routes, `X-Forwarded-For`-style headers, scanner User-Agents without a session, & failed logins each add points.
- **Route map hidden.** Without a session, an unknown `/api/` route answers 401 like a real one, so a wordlist can't tell which routes exist.
- **Alert & block.** 20 points inside 10 minutes raises one alert (Teams, Slack & the Overwatch list) & refuses that IP's API calls for 60 minutes. Dismiss it on the Overwatch page to lift the block (audited). `ATTACK_ALLOW_IPS` exempts your own scanner.
- **Bait credentials.** `/.env` serves a fake file. Its admin password & Meraki key are unique to the install (derived from `SECRET_KEY`); anyone who logs in with that password or sends that key anywhere raises a CRITICAL alert & is blocked. Turn off with `ATTACK_HONEYTOKENS=false` before a third-party pen test if you'd rather they didn't report it.
- **Stolen password.** Three wrong TOTP codes after the right password inside an hour raise a CRITICAL alert: whoever is typing has the password.
- **Scans inside a store.** The site agent watches ARP requests. One MAC asking for 25+ addresses in 60 s (nmap, a TCP connect scan, an agent's scanner) is reported to `/api/v1/ingest/event`. An unapproved device scanning is CRITICAL, an approved PC HIGH; approved store routers & `SWEEP_IGNORE_MACS` are skipped.

## Development

```sh
cd hub && pip install -r requirements.txt && pytest -q          # hub tests (SQLite)
cd site-agent && pip install -r requirements.txt pytest && pytest -q
cd frontend && npm ci && npm run dev   # proxies /api to a hub you run with uvicorn on https://localhost:8443
```

CI (`.github/workflows/ci.yml`) runs the hub, agent & frontend checks, verifies the Alembic migrations match the models on Postgres 16, and builds all 3 images.

### Supply chain

- `hub/requirements.lock` & `site-agent/requirements.lock` pin every Python package, dependencies of dependencies included, to SHA-256 hashes. The images & CI install them with `pip install --require-hashes`, so a package replaced on PyPI fails the build. After changing `requirements.txt`, regenerate the lock: `uv pip compile --python-version 3.12 --generate-hashes requirements.txt -o requirements.lock` (Dependabot's pip PRs only touch `requirements.txt`, so regenerate the lock on those too).
- Base images are pinned by digest, GitHub Actions by commit SHA.
- CI's `dependencies` job runs `pip-audit` on both locks & `npm audit --audit-level=high` on the dashboard, on every push, every PR & every Monday morning.
- `.github/dependabot.yml` opens weekly update PRs for pip, npm, Docker images, Compose images & Actions.

### Audit log integrity

Every audit row stores the SHA-256 of the row before it, so changing or deleting any row breaks the chain from that point. `python -m app.manage verify-audit` walks it & names the first bad row (exit code 3). On Postgres a trigger refuses UPDATE, DELETE & TRUNCATE on `audit_events`. The database owner could drop that trigger, which is why the chain exists, & why a copy off the box matters: set `AUDIT_SYSLOG_HOST` (& `AUDIT_SYSLOG_PORT`, `AUDIT_SYSLOG_PROTOCOL`) to send each event as one JSON line to your SIEM.

### Load tests

Two scripts in `tools/loadtest/` check the hub at fleet size. Both need a running Postgres; neither is part of CI.

- `ingest_load.py` sends ARP, DHCP & mDNS reports for 125 stores × 40 devices (11,000 reports, 64 at a time) to a running hub. Last run: 11,000 of 11,000 accepted at 206 reports/s, p95 874 ms, 20 Postgres connections, 5,000 assets with no duplicates.
- `scan_bench.py` loads real Ubuntu (OSV) & Windows (MSRC) advisories, seeds 145 Ubuntu servers, 375 Windows workstations & 4,500 passive devices, then times the nightly evaluate step twice. Last run: first cycle 87 s + 4 s to rebuild alerts (639,435 findings, 3,420 alerts), second cycle 41 s + 3 s with 0 notifications, 498 MB peak.

Each API worker & Celery process keeps its own connection pool: `DB_POOL_SIZE` (5) plus `DB_MAX_OVERFLOW` (5). With 4 API workers, 4 Celery processes & beat that's at most 90 connections, under Postgres's default limit of 100. Raise `max_connections` in Postgres before you raise either setting.
