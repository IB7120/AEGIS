# AEGIS

AEGIS watches the network of a retailer with one head office & 120+ stores, & tells you what to fix first. A small agent in each store listens to ARP, DHCP & mDNS traffic & reports every device it hears to a central hub. Nothing new gets scanned until an admin approves it. Each night the hub reads approved servers, PCs & routers with read-only credentials, matches what it finds against OSV, NVD, Microsoft's Security Update Guide, CISA KEV & FIRST EPSS, & ranks the result in one list.

What it won't do: patch anything, push firmware, or install an EDR agent. Fixes stay with the vendor tools & the RMM (NinjaOne). The only network changes AEGIS can make are a Meraki client quarantine & a switch-port VLAN move, & both wait for an admin unless you turn automatic quarantine on yourself.

## Quick start

One host, about 5 minutes. You need Docker with Compose v2 & `openssl`.

```sh
git clone https://github.com/IB7120/AEGIS.git && cd AEGIS
./scripts/setup.sh --demo
```

The script writes `.env` from `.env.example` with random Postgres, Redis & session secrets (24 to 48 bytes of hex each), creates a private CA & hub certificate in `certs/`, builds & starts 6 containers, waits for every healthcheck, then creates the first admin & prints its password once. The password is never written to disk.

Open https://localhost:3000 & sign in. The browser complains about the certificate until you trust `certs/ca.crt`. `--demo` loads 4 sample sites whose IDs all start with `DEMO-`. The CVEs in them are real & public (CVE-2023-4911, CVE-2024-6387, CVE-2021-36260 & others), so the risk scores, KEV flags & AI advice behave the way they will on real data. `docker compose exec hub-api python -m app.manage clear-demo` takes them out again.

Re-running `setup.sh` is safe; it keeps `.env`, the certificates & existing admins. On Windows, run it from Git Bash with Docker Desktop running. If you cloned before `.gitattributes` existed, fix the line endings once with `git rm -r -q --cached . && git reset -q --hard`.

## The dashboard

| Page | What's on it |
|---|---|
| Overview | Open alerts by tier, the worst stores, stores whose agent has gone quiet |
| Overwatch | One ranked list across every source: AEGIS scans, Meraki firmware, SentinelOne & NinjaOne cross-checks, cameras, attacks on the hub |
| Fleet alerts | One row per CVE with the stores & devices it touches, KEV & no-patch filters |
| Vulnerability news | 10 feeds, split into "relevant to our network" & everything else |
| Sites, Site topology | Every store, worst open tier, & a drill-down per store with its devices & findings |
| Cameras | Every camera in the fleet, online or dark, its VLAN & its findings |
| Inventory, Approval queue | All devices, & the ones waiting for a yes or no |
| Quarantine | Meraki client blocks: waiting, applied & released |
| VLAN changes | Switch-port VLAN moves: waiting, applied & put back |
| PCI DSS 11.3.1.2 exceptions | CSV download for the assessor |

## What runs where

| Container | Job |
|---|---|
| `postgres` | Assets, findings, alerts, advisories, sessions, audit log (Postgres 16) |
| `redis` | Celery broker & short-lived AI proxy context (1-hour TTL) |
| `hub-api` | FastAPI over HTTPS, reachable only inside the Docker network. Runs `alembic upgrade head` on start. No nmap in this image |
| `celery-worker` | Intel refresh, scans, matching, alerts, quarantine sweep, AI advice. The nightly cycle runs one scan task per store, 4 stores at a time |
| `celery-beat` | The clock. Holds no API keys |
| `frontend` | nginx: the dashboard on port 3000, & the store-agent gateway on 8443 that checks client certificates |
| `site-agent` | One per store, from `docker-compose.agent.yml`. Needs `NET_RAW` & nothing else |

The schedule, in Australia/Sydney time: full cycle at 01:00, KEV refresh every 2 hours from 07:20 to 19:20, quarantine sweep every 2 minutes, news every 30 minutes, email digest at 07:00.

### Container hardening

- Three Docker networks. `edge` holds nginx & hub-api; `data` holds Postgres, Redis & the hub containers & has no route out; `egress` is the worker's only way to the feeds, Meraki, Gemini & the stores. nginx can't open a connection to Postgres or Redis.
- Every container runs with `cap_drop: ALL` & `no-new-privileges`. Postgres & Redis get back the 3 to 5 capabilities their entrypoints need to drop to their own users. The hub containers & nginx run on read-only root filesystems with a 64 MB `/tmp`; nginx runs as uid 101.
- Containers mount `ca.crt`, `hub.crt` & `hub.key` only. The CA private key sits in `ca/ca.key`, which nothing mounts. Back it up offline.
- Redis refuses `CONFIG`, `DEBUG` & `MODULE`, so its password alone can't write files or load code.
- nginx sends a strict Content-Security-Policy, HSTS, `frame-ancestors 'none'`, nosniff & `Referrer-Policy: no-referrer`, hides its version, & allows 10 login attempts a minute per IP. Agent reports only go through the agent port.
- Set `AEGIS_BIND` to the management interface's IP, or ports 3000 & 8443 listen on every network the host is on.

## Adding a store

A store needs two things from the hub: a token & a client certificate.

```sh
docker compose exec hub-api python -m app.manage create-agent-token STORE-001
./scripts/issue-agent-cert.sh STORE-001
```

The token is shown once & stored as a SHA-256 hash. The script writes `certs/agents/STORE-001/` with `ca.crt`, `agent.crt` & `agent.key`; the certificate's CN is the site ID & it's valid for 397 days. On the store's Docker host, put `site-agent/` & `docker-compose.agent.yml` next to a `certs/` folder holding those 3 files, set these in `.env`, & run `docker compose -f docker-compose.agent.yml up -d --build`:

```sh
SITE_ID=STORE-001
HUB_API_URL=https://<hub-dns-name>:8443
AGENT_API_TOKEN=<token from above>
CAPTURE_INTERFACE=eth0
```

Agents talk to nginx on 8443, never to the hub, which has no published port. nginx checks the certificate against the AEGIS CA & forwards 3 paths: passive reports, scan events & health. With `AGENT_MTLS_REQUIRED=true` (the default) the hub refuses a report unless the token, the certificate's CN & the report's `site_id` all name the same store. Tested: right certificate 200, another store's certificate 403, no certificate 403, a certificate from a foreign CA dropped at the TLS handshake.

`python -m app.manage revoke-agent-tokens STORE-001` cuts a store off; the certificate gets nowhere without a live token. The hub certificate has to name the DNS name agents use: `HUB_DNS=hub.example.internal ./scripts/setup.sh`, or issue `certs/hub.crt` from your own CA.

## Credentialed scans

Each approved server, back-of-house box, workstation & router gets one read-only check a night. Credentials come from Vault (KV v2, mount `secret`):

| Device | How it's read | Vault path | Fields |
|---|---|---|---|
| Linux | SSH, 3 fixed commands (`dpkg-query`, `rpm -qa`, `cat /etc/os-release`) | `cyber-consultant/<zone>/ssh-readonly` | `username`, `private_key`, `known_hosts` |
| Windows (WinRM HTTPS on 5986) | One fixed PowerShell line that reads the build from the registry | `cyber-consultant/<zone>/winrm-readonly` | `username`, `password` |
| Routers & firewalls | SNMPv3 authPriv, 4 fixed GETs, no WALK, no SET | `cyber-consultant/store-routers/snmpv3-readonly` | `username`, `auth_key`, `priv_key`, optional `auth_protocol` (SHA256), `priv_protocol` (AES128) |

Zones are `head-office-servers`, `store-routers`, `pos-boh` & `workstations`. An SSH host key that isn't in `known_hosts` is refused, not trusted on first use. WinRM checks the host's certificate; point `WINRM_CA_BUNDLE` at your CA if the system store doesn't have it. Set `VAULT_ADDR` & either `VAULT_ROLE_ID` + `VAULT_SECRET_ID` (AppRole) or `VAULT_TOKEN`. Without Vault the hub still runs; each scan records an error & passive discovery carries on.

Linux packages are matched against OSV.dev's Ubuntu, Debian & Red Hat advisories with real dpkg & rpm version rules; the dpkg comparator agreed with the system `dpkg` on 2,100 of 2,100 test pairs.

Windows is matched by build. Microsoft's Security Update Guide lists, per CVE & Windows version, the build that fixes it (19045.7943 for Windows 10 22H2 in December 2026). Updates are cumulative, so a machine below that build is missing the fix. The hub loads the last `MSRC_MONTHS` (12) of monthly documents. Hotpatched machines run their own build line & can show findings until their next baseline.

Routers: SNMP answers become CPEs for Cisco IOS & IOS XE, Juniper Junos, FortiOS & MikroTik RouterOS, then go through NVD matching.

## Overwatch

One list, worst first, across everything AEGIS can see. Vulnerabilities rank by the alert's risk score: KEV adds 40, EPSS up to 30, internet exposure 15, device criticality 1 to 15, & a vendor floor so an Ubuntu "high" or a CVSS 9.8 never shows as LOW. The same CVE on 40 stores is one row that names all 40.

Tool gaps come from cross-checking AEGIS's own inventory against SentinelOne & NinjaOne: a till with no EDR agent (CRITICAL), an agent silent for 72 hours on a PC still on the network, a Windows patch failed for 7+ days that fixes a KEV CVE, an unapproved device neither tool knows, & a NinjaOne record no store agent has seen. Camera checks & attacks on the hub sit in the same list. News stories that name a row's CVE in the last 30 days are attached to it.

SentinelOne & NinjaOne rows come from the demo seed today. The rules run on whatever is in the `vendor_devices` table; the live read-only connectors aren't built yet.

## Cameras

Meraki MV cameras come from the Meraki sync with their firmware & their status (online, offline, alerting or dormant) from `GET /organizations/{org}/devices/availabilities`, which Meraki refreshes every 5 minutes. Firmware becomes a CPE such as `cpe:2.3:o:cisco:meraki_mv_firmware:5.2` & goes through NVD matching like the MX, MS & MR gear.

Every other make is recognised by the MAC's vendor prefix from the IEEE registry: Hikvision, EZVIZ, Dahua, Axis, Hanwha, Vivotek, Uniview, Avigilon, Mobotix, Reolink, Amcrest, Lorex, Swann, Bosch Security, Pelco & Milesight. There's no console to ask about those, so "online" means a store agent heard the camera in the last `CAMERA_OFFLINE_MINUTES` (60). Approving any device with the Security Camera role puts it on the list too.

Two checks feed Overwatch. A camera that's offline or reporting a fault is MEDIUM; a camera no store agent has heard for 30 days drops off the alarm, because somebody probably took it down. A camera on any VLAN outside `CAMERA_VLANS` is HIGH, because cheap cameras run old web servers: CVE-2021-36260 let anyone on the network run commands as root on a long list of Hikvision models with one crafted HTTP request, & it's been on CISA's KEV list since January 2022. A hijacked camera on the camera VLAN sees other cameras. On the till VLAN it sees the tills.

The PCI report lists cameras as unable to accept credentials, which is true: there's no shell to log in to.

## VLAN changes

Moving a wired device to another VLAN takes two clicks & an approval. Name your VLANs once in `.env`:

```sh
VLAN_PROFILES={"POS": 20, "Staff": 40, "Cameras": 50, "Guest": 99}
```

An analyst picks one from **Change VLAN** on a store page, or **Move to VLAN 50** on a camera that's in the wrong place. Nothing happens until a full admin approves on the **VLAN changes** page. Then AEGIS asks Meraki which switch & port the device is on (`GET /networks/{net}/clients/{mac}`), reads the port, records its current VLAN, & sets the new one with `PUT /devices/{serial}/switch/ports/{port}`. **Put back** restores the recorded VLAN, unless someone has changed the port since; then AEGIS leaves it alone & says so.

It refuses, with the reason on screen:

- a Wi-Fi client, whose VLAN comes from the SSID or a group policy, not a port;
- a trunk, stack or routed port, where one change moves every device behind it;
- a port where Meraki saw any other device in the last 24 hours, such as a desk switch or a phone with a PC behind it;
- Meraki gear itself, whose ports are store uplinks;
- any VLAN not in `VLAN_PROFILES`, so a typo can't drop a till onto VLAN 2004.

Real moves need the Meraki write key. Demo stores use a built-in set (Servers 10, POS 20, Printers 30, Staff 40, Cameras 50, Guest 99) & never call Meraki. Every request, approval, rejection & revert goes into the audit log. A device plugged into the MX's own LAN ports or a non-Meraki switch has no Meraki switch port to change; AEGIS tells you that & you move it by hand.

## Cisco Meraki firmware & quarantine

Set `MERAKI_ORG_ID` & a key. Better, set two: `MERAKI_READ_API_KEY` from an org read-only admin for the sync, & `MERAKI_WRITE_API_KEY` from an admin limited to store networks, used for quarantine & VLAN moves & nothing else. At the start of each intel refresh the hub reads every device in the organisation, turns firmware strings into CPEs (`wireless-29-5-1` becomes `cpe:2.3:o:cisco:meraki_mr_firmware:29.5.1`) & stores them as approved assets at the site each network maps to. Meraki gear is never nmap- or SSH-scanned. Paging links are only followed to Meraki's own hosts over HTTPS, so a forged `Link` header can't walk the API key somewhere else.

Quarantine works on client devices. Every 2 minutes the hub looks for an unapproved device on a business VLAN (`QUARANTINE_ROGUE_VLANS`) & an approved device with an open KEV finding. `QUARANTINE_AUTO_MODE` decides what happens:

| Mode | What it does |
|---|---|
| `off` | Files a request on the Quarantine page & waits for an admin |
| `dry_run` (default) | Records "would have blocked" & alerts; sends nothing to Meraki |
| `live` | Calls `PUT /networks/{net}/clients/{mac}/policy` straight away & pages Teams, Slack or PagerDuty |

In every mode, payment terminals, back-of-house boxes, head office servers, printers, Meraki gear & any MAC in `QUARANTINE_PROTECTED_MACS` wait for an admin & page someone instead. A hostname protects nothing, because any laptop can call itself `TILL-03`. Past 2 automatic KEV blocks at one store, 5 rogue-device blocks at one store, or 10 across the fleet in 24 hours, the rest fall back to approval; a burst like that usually means a bad rule. A device whose IP moved in the last 24 hours, or whose only evidence is an nmap banner, also waits, because whoever holds the IP controls the banner.

Unapproved phones go to `MERAKI_GUEST_GROUP_POLICY_ID` when set; everything else gets `MERAKI_QUARANTINE_GROUP_POLICY_ID` or `Blocked`. **Release** sets the policy back to `Normal`, & AEGIS won't block a released or rejected device again for the same reason. Run a week in `dry_run`, read the "would have blocked" list, then decide.

Test one approval against a client you own & check its policy in the Meraki dashboard first. Client policies apply where an MX or MR sees the client; a device on an MS-only network with no MX in its path isn't stopped by them.

## Vulnerability news

Ten feeds, read every 30 minutes: CISA's KEV additions (with a GitHub mirror if cisa.gov is down), CISA advisories, ASD's ACSC alerts & advisories, Cisco PSIRT, Microsoft MSRC (first revision only), BleepingComputer, The Hacker News, SecurityWeek & Krebs on Security. SecurityWeek is off by default (`NEWS_DISABLED_SOURCES`) because it answered the demo hub with 403. Items are kept 45 days.

The "relevant" tab puts stories naming a CVE that's open on one of your devices first, then stories about a product your inventory runs. Feeds are parsed with `defusedxml`, capped at 8 MB, & only `http(s)` links survive.

## Alerts

Set any of `TEAMS_WEBHOOK_URL`, `SLACK_WEBHOOK_URL`, `PAGERDUTY_ROUTING_KEY` & the `SMTP_*` settings. Teams needs a Workflows "When a Teams webhook request is received" URL; Microsoft retired the Office 365 connector webhooks in 2026. A rescan notifies only on a new, reopened or escalated alert, or a CVE newly added to KEV, so the same issue never pages twice.

Unfixed distro issues alert only at `ALERT_UNFIXED_MIN_PRIORITY` (`high`) or when they're in KEV. On a stock Ubuntu 24.04 host, real OSV data gave 3,007 unfixed findings, 2,421 of them rated negligible, low or medium. Without the filter that's 2,421 alerts nobody can act on.

## AI remediation (optional)

Off until you configure it. `LLM_PROVIDER` picks one of two:

| | `vertex` (default) | `aistudio` |
|---|---|---|
| Endpoint | `australia-southeast1-aiplatform.googleapis.com` | `generativelanguage.googleapis.com` |
| Where prompts are processed | Sydney | Not pinned |
| Sign-in | Service-account key with `roles/aiplatform.user` in `secrets/`, path in `GOOGLE_APPLICATION_CREDENTIALS` | `GEMINI_API_KEY` |
| Also needs | `LLM_PROJECT` & a paid Cloud Billing account | Nothing |
| Default model | `gemini-3.5-flash` | `gemini-3.8-flash` |

Use `vertex` for real stores. On a key with no billing account, Google's Gemini API terms let it use prompts to improve its products & let people read them. `docker compose exec celery-worker python -m app.manage check-llm` confirms the setup. Run it in `celery-worker`; `hub-api` has no outbound network & the check times out there.

Only role, OS release, package, version & CVE leave the network. MACs, IPs, hostnames & store IDs are stripped, & a last check blocks the request if one slips through. The AI writes advice; it never decides what's vulnerable. Advice that contains a destructive command loses its draft script.

## PCI DSS 11.3.1.2 report

`GET /api/v1/compliance/pci-exception-log` exports a CSV with a status column. `EXCEPTION` rows are devices that can't accept credentials: printers & cameras. `GAP` rows are in-scope systems that accept credentials but have no successful authenticated scan; an assessor won't accept those as exceptions, so fix them. The rest are `OUT OF SCOPE` (BYOD), `EXCLUDED BY POLICY` (needs a documented compensating control) & `UNCLASSIFIED` (approve & classify first).

## Sign-in, roles & audit

- **Sessions live in Postgres.** The cookie (`__Host-aegis_session`, HttpOnly, Secure, SameSite=Strict) holds a random token & the hub keeps its SHA-256. Logging out, a password or role change, or disabling a user kills the session, so a copied cookie stops working. Sessions end after 480 minutes, or 60 unused.
- **Authenticator codes.** `python -m app.manage enable-mfa <user>` prints a TOTP secret & an `otpauth://` link. A code works once. `REQUIRE_MFA=true` refuses anyone not enrolled.
- **Lockout.** 5 failures for one username from one IP lock that pair for 15 minutes; 25 for one username from anywhere lock the username; 20 from one IP across usernames lock the IP. A wrong username takes as long to refuse as a wrong password.
- **Roles.** `viewer` reads. `analyst` also approves devices, sets alert status, requests quarantine & VLAN changes, refreshes news & exports the PCI list. `admin` also approves, rejects & releases quarantine, approves & reverts VLAN changes, & reads the audit log.
- **CSRF guard.** Every write needs `X-Requested-With: aegis` (the dashboard sends it) & a matching `Origin`. `/docs` & `/openapi.json` are off.

Account commands, all `python -m app.manage <command> <username>`: `create-admin`, `set-password`, `set-role`, `enable-mfa`, `disable-mfa`, `disable-admin`, `revoke-sessions`.

Every login, approval, alert change, quarantine step, VLAN change, PCI export & account change goes to `audit_events` (`GET /api/v1/audit`, admin only). Each row stores the SHA-256 of the row before it, so editing or deleting one breaks the chain from that point; `python -m app.manage verify-audit` names the first bad row & exits 3. A Postgres trigger refuses UPDATE, DELETE & TRUNCATE on the table. The database owner can drop that trigger, which is why `AUDIT_SYSLOG_HOST` exists: it copies each event as one JSON line to your SIEM.

## Attack watch

Built against the playbooks in [ARTEX](https://github.com/BaaRai/ARTEX), an open-source team of LLM agents that runs ffuf, nuclei, bbot, curl & a headless browser against a target. A person clicking through the dashboard leaves none of the marks those tools leave, so AEGIS counts them.

- **Tripwire paths.** The dashboard uses hash routes (`#/alerts`), so a browser only ever asks nginx for `/`, `/index.html` & `/assets/*`. Anything else goes to the tripwire & answers 404. Wordlist favourites (`/.env`, `/.git/config`, `/swagger.json`, `/graphql`, `/mcp`, `/v1/chat/completions`, `/wp-admin`, backups) score 10 points; other guesses score 1.
- **API behaviour.** Unknown `/api/` routes, 405 method swaps, 422 fuzzed input, writes without the dashboard header, injection strings (`../`, `$ne`, `' or 1=1`, `${jndi:`, OAST callback domains), bearer tokens on dashboard routes, `X-Forwarded-For` tricks, scanner User-Agents & failed logins each add points. Without a session an unknown `/api/` route answers 401 like a real one, so a wordlist can't map the API.
- **Alert & block.** 20 points in 10 minutes raises one alert & refuses that IP's API calls for 60 minutes. Dismissing it on Overwatch lifts the block (audited). `ATTACK_ALLOW_IPS` exempts your own scanner.
- **Bait credentials.** `/.env` serves a fake file whose admin password & Meraki key are unique to the install. Anyone who uses either one raises a CRITICAL alert & gets blocked. Set `ATTACK_HONEYTOKENS=false` before a third-party pen test if you'd rather they didn't report it.
- **Stolen password.** Three wrong TOTP codes after the right password within an hour is CRITICAL: whoever is typing has the password.
- **Scans inside a store.** One MAC asking ARP for 25+ addresses in 60 seconds is reported by the site agent. An unapproved device doing it is CRITICAL, an approved PC HIGH; store routers & `SWEEP_IGNORE_MACS` are skipped.

## Development

```sh
cd hub && pip install -r requirements.txt && pytest -q          # 419 hub tests on SQLite
cd site-agent && pip install -r requirements.txt pytest && pytest -q
cd frontend && npm ci && npm run dev   # proxies /api to a hub on https://localhost:8443
```

CI runs the hub, agent & frontend checks, verifies the Alembic migrations against the models on Postgres 16, & builds all 3 images.

**Supply chain.** `hub/requirements.lock` & `site-agent/requirements.lock` pin every Python package, dependencies included, to SHA-256 hashes, & the images install them with `--require-hashes`; a package swapped on PyPI fails the build. After changing `requirements.txt`, regenerate the lock with `uv pip compile --python-version 3.12 --generate-hashes requirements.txt -o requirements.lock`. Dependabot's pip PRs only touch `requirements.txt`, so regenerate on those too. Base images are pinned by digest & Actions by commit SHA. CI runs `pip-audit` & `npm audit --audit-level=high` on every push, every PR & every Monday.

**Load tests** live in `tools/loadtest/` & need a running Postgres; they aren't in CI.

- `ingest_load.py`: 125 stores × 40 devices, 11,000 reports, 64 at a time. Last run: 11,000 of 11,000 accepted at 206 a second, p95 874 ms, 5,000 assets, no duplicates.
- `scan_bench.py`: 145 Ubuntu servers, 375 Windows PCs & 4,500 passive devices against real OSV & MSRC data. Last run: first nightly evaluate 87 s (639,435 findings, 3,420 alerts), second 41 s with 0 notifications, 498 MB peak.

Each API worker & Celery process keeps its own pool: `DB_POOL_SIZE` (5) plus `DB_MAX_OVERFLOW` (5). 4 API workers, 4 Celery processes & beat come to at most 90 connections against Postgres's default limit of 100. Raise `max_connections` before you raise either setting.
