"""Allowlist-only privacy proxy between the hub and the cloud LLM.

Only six fields ever leave the network, and they're checked twice:
  1. Structural: SanitizedLLMRequest forbids extra fields, so IPs, MACs, hostnames,
     site IDs and banners have nowhere to go.
  2. Content: the short structured fields (role, OS, version, CVE) are rejected
     outright if they contain an internal identifier, because they never should.
     The public advisory text is *redacted* instead, since vendor advisories quote
     example addresses all the time and dropping the whole advisory helps no one.
Local identifiers are parked in Redis under a random correlation ID and re-attached
after the LLM answers, so any worker can rehydrate a response.
"""
import ipaddress
import json
import re
import uuid
from typing import Any, Dict, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
# IPv6 candidates are validated with ipaddress, so "std::string" or "a::b" in advisory prose isn't redacted
_IPV6_CANDIDATE = re.compile(r"(?<![0-9A-Za-z:.])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?![0-9A-Za-z:])")


class _IPv6Pattern:
    """Duck-types the two re.Pattern methods we use, but only matches real IPv6 addresses."""

    @staticmethod
    def _valid(text: str) -> bool:
        try:
            ipaddress.IPv6Address(text)
            return True
        except ValueError:
            return False

    def search(self, value: str):
        return next((m for m in _IPV6_CANDIDATE.finditer(value) if self._valid(m.group())), None)

    def sub(self, replacement: str, value: str) -> str:
        return _IPV6_CANDIDATE.sub(lambda m: replacement if self._valid(m.group()) else m.group(), value)


IPV6_RE = _IPv6Pattern()
MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
INTERNAL_DOMAIN_RE = re.compile(r"\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.(?:local|internal|corp|lan|retail|home|intranet)\b",
                                re.IGNORECASE)
STORE_TOKEN_RE = re.compile(r"\b(?:STORE|BRANCH|POS|HO|SITE)[-_]?\d{2,4}\b", re.IGNORECASE)

_PATTERNS = (
    (MAC_RE, "MAC address", "[REDACTED-MAC]"),       # before IPv6: a MAC looks like hex groups too
    (IPV4_RE, "IPv4 address", "[REDACTED-IP]"),
    (IPV6_RE, "IPv6 address", "[REDACTED-IP]"),
    (INTERNAL_DOMAIN_RE, "internal hostname/domain", "[REDACTED-HOST]"),
    (STORE_TOKEN_RE, "internal store identifier", "[REDACTED-SITE]"),
)

CONTEXT_TTL_SEC = 3600


class PrivacyLeakageError(ValueError):
    """Raised when forbidden internal identifiers are detected in an outbound payload."""


def find_leak(value: str) -> Optional[str]:
    for pattern, label, _ in _PATTERNS:
        if pattern.search(value):
            return label
    return None


def redact(value: str) -> str:
    for pattern, _, replacement in _PATTERNS:
        value = pattern.sub(replacement, value)
    return value


class SanitizedLLMRequest(BaseModel):
    """Strict allowlist schema: extra fields (IPs, MACs, hostnames, banners) are rejected."""
    model_config = ConfigDict(extra="forbid")

    generic_asset_role: str = Field(..., max_length=80)
    os_family: str = Field(..., max_length=80)
    software_version: str = Field(..., max_length=100)
    cve_id: str = Field(..., pattern=r"^CVE-\d{4}-\d{4,7}$")
    public_advisory_text: str = Field(..., max_length=4000)
    patch_available: bool = True

    @field_validator("generic_asset_role", "os_family", "software_version")
    @classmethod
    def block_internal_identifiers(cls, value: str) -> str:
        label = find_leak(value)
        if label:
            # Pydantic wraps this in a ValidationError; check_outbound() re-raises it plainly
            raise PrivacyLeakageError(f"Blocked outbound LLM payload containing {label}.")
        return value

    @field_validator("public_advisory_text")
    @classmethod
    def redact_advisory(cls, value: str) -> str:
        return redact(value)


class _MemoryStore:
    """Fallback when Redis isn't reachable (tests, demo mode). Single-process only."""

    def __init__(self) -> None:
        self._data: Dict[str, str] = {}

    def setex(self, key: str, ttl: int, value: str) -> None:
        self._data[key] = value

    def getdel(self, key: str) -> Optional[str]:
        return self._data.pop(key, None)


def _default_store():
    try:
        import redis

        from app.config import settings

        client = redis.Redis.from_url(settings.redis_url, socket_connect_timeout=2)
        client.ping()
        return client
    except Exception:  # noqa: BLE001
        return _MemoryStore()


class AllowlistPrivacyProxy:
    def __init__(self, store=None) -> None:
        self._store = store if store is not None else _default_store()

    def sanitize_for_outbound(self, internal_record: Dict[str, Any]) -> tuple[str, SanitizedLLMRequest]:
        correlation_id = str(uuid.uuid4())
        local = {
            "site_ids": internal_record.get("site_ids", []),
            "asset_ids": internal_record.get("asset_ids", []),
            "hostnames": internal_record.get("hostnames", []),
            "ip_addresses": internal_record.get("ip_addresses", []),
        }
        try:
            sanitized = SanitizedLLMRequest(
                generic_asset_role=internal_record["generic_asset_role"],
                os_family=internal_record["os_family"],
                software_version=internal_record["software_version"],
                cve_id=internal_record["cve_id"],
                public_advisory_text=internal_record["public_advisory_text"],
                patch_available=bool(internal_record.get("patch_available", True)),
            )
        except ValueError as exc:
            # Surface the leak as its own type instead of a generic ValidationError
            if "Blocked outbound LLM payload" in str(exc):
                raise PrivacyLeakageError(str(exc)) from exc
            raise
        # Final belt-and-braces check on the exact bytes that will be sent
        wire = sanitized.model_dump_json()
        for pattern, label, _ in _PATTERNS:
            if pattern.search(wire):
                raise PrivacyLeakageError(f"Blocked outbound LLM payload containing {label}.")
        self._store.setex(f"dcc:proxy:{correlation_id}", CONTEXT_TTL_SEC, json.dumps(local))
        return correlation_id, sanitized

    def rehydrate_response(self, correlation_id: str, llm_response: Dict[str, Any]) -> Dict[str, Any]:
        raw = self._store.getdel(f"dcc:proxy:{correlation_id}")
        local = json.loads(raw) if raw else {}
        return {**llm_response, "local_context": local}
