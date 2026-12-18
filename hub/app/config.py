from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import Literal, List


class Settings(BaseSettings):
    database_url: str
    db_pool_size: int = 5
    db_max_overflow: int = 5
    db_pool_timeout: int = 15
    redis_url: str
    vault_addr: str = "https://vault.internal.retail.local:8200"
    vault_token: str = ""
    vault_role_id: str = ""
    vault_secret_id: str = ""
    vault_approle_mount: str = "approle"
    # CA bundle that signed the Windows hosts' WinRM HTTPS certificates; empty = system store
    winrm_ca_bundle: str = ""
    # Months of Microsoft security updates to load for Windows matching (about 20 MB each)
    msrc_months: int = 12
    # A store's nightly scan stops cleanly after this long, keeping the hosts it finished
    scan_site_minutes: int = 120
    vault_mount_point: str = "secret"

    # Auth: signs admin session cookies. Generate with: python -c "import secrets; print(secrets.token_urlsafe(48))"
    secret_key: str = Field(..., min_length=32)
    session_ttl_minutes: int = 480
    # A session nobody has used for this long ends, whatever its TTL says
    session_idle_minutes: int = 60
    # true = every login needs a TOTP code; users without one are refused until enrolled
    # (python -m app.manage enable-mfa <user>). Users who enrolled always need it.
    require_mfa: bool = False
    # Keep True in production; the cookie then only travels over HTTPS
    cookie_secure: bool = True
    # Store agents must present a client certificate whose CN is their SITE_ID
    agent_mtls_required: bool = False

    # Optional AI remediation text from Gemini. Leave it unconfigured & the hub runs without it.
    # LLM_PROVIDER picks the endpoint:
    #   vertex   - Vertex AI in LLM_REGION (australia-southeast1), billed to LLM_PROJECT, signed in
    #              with a service account. Prompts are processed in Sydney.
    #   aistudio - the Gemini API (generativelanguage.googleapis.com) with GEMINI_API_KEY. Not pinned
    #              to any region. On a key with no Cloud Billing account Google's terms let it use
    #              prompts to improve its products & let human reviewers read them.
    # Confirm either one with: python -m app.manage check-llm
    llm_provider: Literal["vertex", "aistudio"] = "vertex"
    llm_project: str = ""
    llm_region: str = "australia-southeast1"
    # Empty = the provider's default below. gemini-3.5-flash is in Google's data-residency table for
    # australia-southeast1 (checked 15 Dec 2026); on the Gemini API it now routes to gemini-3.6-flash,
    # so that provider defaults to gemini-3.8-flash, the current stable Flash model there.
    llm_model: str = ""
    # Path to a service-account JSON key with roles/aiplatform.user; empty = workload identity
    google_application_credentials: str = ""
    gemini_api_key: str = ""

    @property
    def llm_model_id(self) -> str:
        return self.llm_model or {"vertex": "gemini-3.5-flash", "aistudio": "gemini-3.8-flash"}[self.llm_provider]

    @property
    def llm_enabled(self) -> bool:
        if self.llm_provider == "aistudio":
            return bool(self.gemini_api_key)
        return bool(self.llm_project)

    # Unfixed distro vulnerabilities only raise alerts at or above this distro priority
    # (negligible, low, medium, high, critical). KEV-listed CVEs always alert.
    alert_unfixed_min_priority: str = "high"

    # A new wired device at a site older than this many days raises a rogue-device alert
    rogue_device_after_days: int = 7

    # Hardcoded Legacy & Network Exclusions
    excluded_ips: List[str] = []       # e.g., ["10.10.50.0/24", "10.0.1.99"]
    sensitive_vlans: List[int] = []    # e.g., [99, 150, 200]

    # Threat Intel APIs
    nvd_api_key: str = ""
    github_token: str = ""

    # Alerting Channels
    teams_webhook_url: str = ""
    slack_webhook_url: str = ""
    pagerduty_routing_key: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = "sec-consultant@retail.local"
    smtp_recipients: List[str] = []

    # Cisco Meraki Dashboard API. Empty key = Meraki sync and quarantine are off.
    # Read-only work (firmware sync) only needs an org read-only key; quarantine needs write.
    meraki_api_key: str = ""
    # Better: two keys from two Meraki admin accounts. The read key (org read-only) does the
    # firmware sync; the write key (network-level full access to store networks only) is used
    # for nothing but quarantine. Either one empty falls back to MERAKI_API_KEY.
    meraki_read_api_key: str = ""
    meraki_write_api_key: str = ""

    @property
    def meraki_read_key(self) -> str:
        return self.meraki_read_api_key or self.meraki_api_key

    @property
    def meraki_write_key(self) -> str:
        return self.meraki_write_api_key or self.meraki_api_key
    meraki_org_id: str = ""
    meraki_base_url: str = "https://api.meraki.com/api/v1"
    # Network name -> AEGIS site ID is the default; this JSON maps network IDs explicitly
    meraki_network_sites: dict[str, str] = {}
    # Empty = quarantine sets the client to "Blocked". Set a group policy ID to move it to a
    # locked-down policy (e.g. a quarantine VLAN) instead.
    meraki_quarantine_group_policy_id: str = ""
    # The nightly cycle proposes quarantine for devices with an open KEV-listed finding.
    quarantine_propose_kev: bool = True
    # Automatic quarantine. off = every block waits for an admin; dry_run = log "would have
    # blocked" and send nothing to Meraki; live = block without waiting, within the limits below.
    quarantine_auto_mode: Literal["off", "dry_run", "live"] = "dry_run"
    # VLANs where an unapproved device is cut off (payment and back-office networks)
    quarantine_rogue_vlans: List[int] = []
    quarantine_rogue_minutes: int = 15
    # Unapproved phones/laptops go to this group policy (e.g. guest internet only) instead of
    # Blocked. Empty = the quarantine policy above.
    meraki_guest_group_policy_id: str = ""
    # Daily automatic-block budgets. KEV blocks hit approved business devices, so they get the
    # small budget; unapproved devices on a restricted VLAN get their own, so a few junk MACs
    # can't use up the budget a real intrusion needs.
    quarantine_auto_store_daily_max: int = 2
    quarantine_auto_rogue_store_daily_max: int = 5
    quarantine_auto_fleet_daily_max: int = 10
    # Never blocked automatically (still alerted and queued for approval)
    quarantine_protected_roles: List[str] = ["POS Back-of-House System", "Head Office Server", "Store Router"]
    # Classes come from the MAC vendor prefix. A device's hostname is never a reason to protect
    # it: anyone can name a laptop "TILL-03". Approve real tills, or list their MACs below.
    quarantine_protected_classes: List[str] = ["Payment terminal", "Network device", "Printer"]
    quarantine_protected_macs: List[str] = []

    # VLAN changes. Named VLANs an admin can move a wired device to, as JSON:
    #   VLAN_PROFILES={"POS": 20, "Staff": 40, "Cameras": 50, "Guest": 99}
    # Empty = VLAN changes are off for real stores (DEMO- stores use a built-in demo set).
    # Only these VLANs can be picked, so a typo can't drop a till onto a VLAN that doesn't exist.
    vlan_profiles: dict[str, int] = {}
    # VLANs cameras belong on. A camera seen on any other VLAN is flagged in Overwatch.
    # Empty = any profile whose name contains "camera".
    camera_vlans: List[int] = []
    # A camera no console reports on counts as offline when no store agent has seen it this long
    camera_offline_minutes: int = 60

    # An approved device's scan target only moves to a new IP after the new IP has been reported
    # for this long and the old one has gone quiet. A MAC answering on two IPs is a conflict.
    ip_move_confirm_minutes: int = 10
    # Automatic quarantine waits for an admin on devices whose IP moved or conflicted this recently
    ip_move_quarantine_hold_hours: int = 24
    # New devices one store may add per hour; more is a flood from a stolen agent or a MAC spoofer
    ingest_new_devices_per_site_hour: int = 300

    # Copy every audit event to a syslog server/SIEM as one JSON line, so a copy lives off this
    # host. Empty = no copy. RFC 5424 over TCP is more reliable than UDP for audit trails.
    audit_syslog_host: str = ""
    audit_syslog_port: int = 514
    audit_syslog_protocol: Literal["udp", "tcp"] = "tcp"

    # Vulnerability news tab. Feeds are read every 30 minutes by the beat schedule.
    # Comma-separated source IDs to skip, e.g. "krebs,thehackernews". IDs are in app/news/feeds.py.
    # SecurityWeek answers the hub with HTTP 403 (it blocks non-browser clients), so it starts off.
    news_disabled_sources: str = "securityweek"
    # Items older than this drop off the tab and out of the database
    news_keep_days: int = 45

    # Attack watch: spots scanners & AI pen-test agents (ARTEX and the like) probing the hub.
    # Each odd request scores points against the client's IP; reaching the threshold inside the
    # window raises an alert and, unless block minutes is 0, refuses that IP's API calls.
    attack_watch_enabled: bool = True
    attack_score_threshold: int = 20
    attack_window_minutes: int = 10
    attack_block_minutes: int = 60
    # Never blocked or alerted on (still logged): your own vulnerability scanner, say.
    # If every admin reaches the hub through one proxy address, list it here too.
    attack_allow_ips: List[str] = []
    # Serve a bait /.env whose fake admin password & Meraki key raise a critical alert when used
    attack_honeytokens: bool = True
    # Store agents report a device that ARP-requests this many addresses within a minute.
    # These MACs (a core switch or a monitoring box that pings everything) are never reported.
    sweep_ignore_macs: List[str] = []

    model_config = SettingsConfigDict(env_file=".env")


settings = Settings()
