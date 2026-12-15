from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import List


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
    vault_mount_point: str = "secret"

    # Auth: signs admin session cookies. Generate with: python -c "import secrets; print(secrets.token_urlsafe(48))"
    secret_key: str = Field(..., min_length=32)
    session_ttl_minutes: int = 480
    # Keep True in production; the cookie then only travels over HTTPS
    cookie_secure: bool = True
    # Store agents must present a client certificate whose CN is their SITE_ID
    agent_mtls_required: bool = False

    # Sydney-region Cloud LLM (Zero Data Retention)
    # Optional. Leave LLM_PROJECT empty and the hub runs without AI remediation text.
    # gemini-3.5-flash is listed in Google's data-residency table for australia-southeast1
    # (checked 15 Dec 2026). Confirm on your own project with: python -m app.manage check-llm
    llm_project: str = ""
    llm_region: str = "australia-southeast1"
    llm_model: str = "gemini-3.5-flash"
    # Path to a service-account JSON key with roles/aiplatform.user; empty = workload identity
    google_application_credentials: str = ""

    @property
    def llm_enabled(self) -> bool:
        return bool(self.llm_project and self.llm_model)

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

    model_config = SettingsConfigDict(env_file=".env")


settings = Settings()
