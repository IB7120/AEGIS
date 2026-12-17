"""Check news items against the fleet, at read time, so a device found vulnerable
after the story was stored still lights it up.

Strong match: the item names a CVE that is an open finding on at least one device.
Lead: the item names a product the fleet runs. News text rarely says which versions
are affected, so a lead means "read this", not "you're vulnerable".
"""
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timezone
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import ApprovalStatus, Asset, CveIntel, Finding, FindingStatus
from app.overwatch.models import VendorDevice
from app.vuln_engine.cpe import parse_cpe


@dataclass
class Term:
    label: str
    pattern: re.Pattern
    devices: set = field(default_factory=set)


def _rx(p: str) -> re.Pattern:
    return re.compile(p, re.IGNORECASE)


# CPE vendor:product -> (label, pattern). Names like "ios" would also hit Apple iPhone
# stories, so the products AEGIS knows about get a hand-written pattern.
CPE_TERMS: dict[str, tuple[str, str]] = {
    "cisco:ios": ("Cisco IOS", r"\bCisco IOS\b(?! XR)"),
    "cisco:ios_xe": ("Cisco IOS XE", r"\bIOS XE\b"),
    "juniper:junos": ("Junos OS", r"\bJunos\b"),
    "fortinet:fortios": ("FortiOS", r"\bFortiOS\b|\bFortiGate\b"),
    "mikrotik:routeros": ("MikroTik RouterOS", r"\bRouterOS\b|\bMikroTik\b"),
    "apache:http_server": ("Apache HTTP Server", r"\bApache HTTP\b|\bApache httpd\b"),
    "openbsd:openssh": ("OpenSSH", r"\bOpenSSH\b"),
    "openssl:openssl": ("OpenSSL", r"\bOpenSSL\b"),
    "f5:nginx": ("nginx", r"\bnginx\b"),
    "nginx:nginx": ("nginx", r"\bnginx\b"),
}

# Package name (deb source or rpm) prefix -> (label, pattern). Only packages that turn
# up in vulnerability news; "bash" or "less" would match half of all English text.
PACKAGE_TERMS: dict[str, tuple[str, str]] = {
    "openssh": ("OpenSSH", r"\bOpenSSH\b"),
    "openssl": ("OpenSSL", r"\bOpenSSL\b"),
    "glibc": ("glibc", r"\bglibc\b|\bGNU C Library\b"),
    "sudo": ("sudo", r"\bsudo\b"),
    "nginx": ("nginx", r"\bnginx\b"),
    "apache2": ("Apache HTTP Server", r"\bApache HTTP\b|\bApache httpd\b"),
    "httpd": ("Apache HTTP Server", r"\bApache HTTP\b|\bApache httpd\b"),
    "curl": ("curl", r"\bcurl\b|\blibcurl\b"),
    "xz-utils": ("XZ Utils", r"\bXZ Utils\b|\bliblzma\b"),
    "xz": ("XZ Utils", r"\bXZ Utils\b|\bliblzma\b"),
    "samba": ("Samba", r"\bSamba\b"),
    "bind9": ("BIND", r"\bBIND 9\b|\bISC BIND\b"),
    "postgresql": ("PostgreSQL", r"\bPostgreSQL\b"),
    "policykit-1": ("polkit", r"\bpolkit\b"),
    "polkit": ("polkit", r"\bpolkit\b"),
    "cups": ("CUPS", r"\bCUPS\b"),
    "exim4": ("Exim", r"\bExim\b"),
    "openjdk": ("Java (OpenJDK)", r"\bOpenJDK\b|\bOracle Java\b"),
    "linux": ("Linux kernel", r"\bLinux kernel\b"),
}

_GENERIC_STOP = {"server", "firmware", "router", "system", "linux", "windows", "client", "agent", "http"}
_SKIP_STATUSES = (ApprovalStatus.BYOD_PASSIVE_ONLY, ApprovalStatus.BLOCKED_EXCLUDED)


def _package_term(name: str) -> tuple[str, str] | None:
    for prefix, term in PACKAGE_TERMS.items():
        if name == prefix or name.startswith(prefix + "-") or (prefix in ("postgresql", "openjdk") and name.startswith(prefix)):
            return term
    return None


def fleet_terms(db: Session) -> list[Term]:
    """Product names the fleet runs, each with the devices that run it."""
    terms: dict[str, Term] = {}

    def add(label: str, pattern: str, device) -> None:
        t = terms.get(label)
        if t is None:
            t = terms[label] = Term(label, _rx(pattern))
        t.devices.add(device)

    rows = db.execute(select(Asset.id, Asset.os_family, Asset.os_release, Asset.cpes, Asset.source_packages,
                             Asset.installed_packages).where(Asset.status.not_in(_SKIP_STATUSES)))
    for aid, os_family, os_release, cpes, source_pkgs, installed in rows:
        fam = (os_family or "").lower()
        rel = (os_release or "").lower()
        if fam.startswith("cisco meraki"):
            add("Cisco Meraki", r"\bMeraki\b", aid)
        if rel.startswith("ubuntu") or "ubuntu" in fam:
            add("Ubuntu", r"\bUbuntu\b", aid)
        if rel.startswith("debian") or "debian" in fam:
            add("Debian", r"\bDebian\b", aid)
        if rel.startswith(("rhel", "redhat")) or "red hat" in fam:
            add("Red Hat Enterprise Linux", r"\bRed Hat\b|\bRHEL\b", aid)
        if "windows" in fam:
            add("Windows Server" if "server" in fam else "Windows", r"\bWindows Server\b" if "server" in fam else r"\bWindows\b", aid)
        for raw in cpes or []:
            cpe = parse_cpe(raw)
            if cpe is None or cpe.product.startswith("meraki_"):
                continue
            label, pattern = CPE_TERMS.get(cpe.product_key, (None, None))
            if label is None:
                name = cpe.product.removesuffix("_firmware").replace("_", " ")
                if len(name) < 5 or name in _GENERIC_STOP:
                    continue
                label, pattern = name, r"\b" + re.escape(name) + r"\b"
            add(label, pattern, aid)
        for name in {*(source_pkgs or {}), *(installed or {})}:
            term = _package_term(name.lower())
            if term:
                add(*term, aid)

    for source, ext in db.execute(select(VendorDevice.source, VendorDevice.external_id)):
        if source == "sentinelone":
            add("SentinelOne", r"\bSentinelOne\b", ("s1", ext))
        elif source == "ninjaone":
            add("NinjaOne", r"\bNinjaOne\b|\bNinjaRMM\b", ("ninja", ext))
    return list(terms.values())


def iso_utc(dt) -> str | None:
    if dt is None:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()


def annotate(db: Session, items: Iterable, terms: list[Term] | None = None) -> list[dict]:
    """Each item as a dict for the API, with its fleet matches attached."""
    items = list(items)
    terms = fleet_terms(db) if terms is None else terms
    all_cves = {c for i in items for c in (i.cve_ids or [])}

    hits: dict[str, dict] = defaultdict(lambda: {"devices": set(), "sites": set()})
    kev: set[str] = set()
    if all_cves:
        rows = db.execute(select(Finding.cve_id, Asset.id, Asset.site_id)
                          .join(Asset, Asset.id == Finding.asset_id)
                          .where(Finding.status == FindingStatus.OPEN, Finding.cve_id.in_(all_cves)))
        for cve, aid, site in rows:
            hits[cve]["devices"].add(aid)
            hits[cve]["sites"].add(site)
        kev = set(db.scalars(select(CveIntel.cve_id).where(CveIntel.cve_id.in_(all_cves), CveIntel.in_kev)))

    out = []
    for i in items:
        cves = list(i.cve_ids or [])
        devices: set = set()
        sites: set = set()
        fleet_cves = []
        for c in cves:
            if c in hits:
                fleet_cves.append(c)
                devices |= hits[c]["devices"]
                sites |= hits[c]["sites"]
        text = f"{i.title}\n{i.summary or ''}"
        products = sorted(({"label": t.label, "devices": len(t.devices)} for t in terms if t.pattern.search(text)),
                          key=lambda p: -p["devices"])[:4]
        out.append({
            "id": i.id, "source": i.source, "title": i.title, "url": i.url, "summary": i.summary or "",
            "published_at": iso_utc(i.published_at),
            # A KEV catalog item is KEV by definition, even before the 2-hourly KEV refresh
            "cve_ids": cves, "kev_cves": cves if i.source == "cisa_kev" else [c for c in cves if c in kev],
            "fleet": {"cves": fleet_cves, "devices": len(devices), "sites": sorted(sites)} if fleet_cves else None,
            "products": products,
            "relevance": "fleet" if fleet_cves else ("product" if products else "none"),
        })
    return out
