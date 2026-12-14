import re
import uuid
from typing import Dict, Any, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator

# Patterns that must NEVER cross the network boundary to a cloud LLM
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
INTERNAL_DOMAIN_RE = re.compile(r"\b[a-zA-Z0-9-]+\.(?:local|internal|corp|lan|retail)\b", re.IGNORECASE)
STORE_TOKEN_RE = re.compile(r"\b(?:STORE|BRANCH|POS|HO)[-_]?\d{2,4}\b", re.IGNORECASE)


class PrivacyLeakageError(ValueError):
    """Raised when forbidden internal identifiers are detected in an outbound payload."""


class SanitizedLLMRequest(BaseModel):
    """Strict allowlist schema: extra fields (IPs, MACs, hostnames, banners) are rejected/dropped."""
    model_config = ConfigDict(extra="forbid")

    generic_asset_role: str = Field(..., max_length=80)
    os_family: str = Field(..., max_length=80)
    software_version: str = Field(..., max_length=100)
    cve_id: str = Field(..., pattern=r"^CVE-\d{4}-\d{4,7}$")
    public_advisory_text: str = Field(..., max_length=4000)
    patch_available: bool = True

    @field_validator("generic_asset_role", "os_family", "software_version", "public_advisory_text")
    @classmethod
    def block_internal_identifiers(cls, value: str) -> str:
        for pattern, label in (
            (IPV4_RE, "IPv4 address"),
            (MAC_RE, "MAC address"),
            (INTERNAL_DOMAIN_RE, "internal hostname/domain"),
            (STORE_TOKEN_RE, "internal store identifier"),
        ):
            if pattern.search(value):
                raise PrivacyLeakageError(f"Blocked outbound LLM payload containing {label}.")
        return value


class AllowlistPrivacyProxy:
    """
    Intercepts internal findings, strips all enterprise topology/PII via strict allowlist,
    and re-attaches local identifiers after the Sydney-region LLM responds.
    """

    def __init__(self) -> None:
        self._local_context: Dict[str, Dict[str, Any]] = {}

    def sanitize_for_outbound(self, internal_record: Dict[str, Any]) -> tuple[str, SanitizedLLMRequest]:
        correlation_id = str(uuid.uuid4())
        # Store sensitive identifiers locally only
        self._local_context[correlation_id] = {
            "site_ids": internal_record.get("site_ids", []),
            "asset_ids": internal_record.get("asset_ids", []),
            "hostnames": internal_record.get("hostnames", []),
            "ip_addresses": internal_record.get("ip_addresses", []),
        }

        # Explicitly project ONLY allowlisted fields
        sanitized = SanitizedLLMRequest(
            generic_asset_role=internal_record["generic_asset_role"],
            os_family=internal_record["os_family"],
            software_version=internal_record["software_version"],
            cve_id=internal_record["cve_id"],
            public_advisory_text=internal_record["public_advisory_text"],
            patch_available=bool(internal_record.get("patch_available", True)),
        )
        return correlation_id, sanitized

    def rehydrate_response(self, correlation_id: str, llm_response: Dict[str, Any]) -> Dict[str, Any]:
        local_meta = self._local_context.pop(correlation_id, {})
        return {
            **llm_response,
            "local_context": local_meta,
        }
