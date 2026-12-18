"""The scan -> match -> alert pipeline. Celery tasks in celery_app.py call these.

Every function takes a SQLAlchemy session and commits nothing itself, so tests
can run the whole chain inside one transaction.
"""
import logging
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Callable, Iterable, Optional

import httpx
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value

from app.alerts.engine import calculate_composite_risk_score, determine_dispatch_tier, vendor_severity
from app.config import settings
from app.database import (
    Advisory, AlertStatus, ApprovalStatus, Asset, AssetRole, CveIntel, Finding, FindingStatus, FleetAlert,
)
from app.gatekeeper.classifier import AUTH_ELIGIBLE_ROLES
from app.threat_intel import feeds, msrc, osv
from app.vuln_engine.cpe import normalize_cpe, parse_cpe
from app.vuln_engine.matcher import AdvisoryRange, Match, dedupe, match_cpes, match_packages

log = logging.getLogger("dcc.pipeline")

WINDOWS = "windows"   # Asset.os_release for WinRM-scanned hosts; installed_packages = {msrc product: build}
SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _now() -> datetime:
    return datetime.now(timezone.utc)


# --- Threat intel refresh ----------------------------------------------------

def _ecosystem_scope(prefixes: list[str]):
    """SQL filter for an OS release's OSV ecosystems ("Red Hat:enterprise_linux:9::" is a prefix)."""
    return or_(*[Advisory.ecosystem.startswith(p) if p.endswith(":") else Advisory.ecosystem == p
                 for p in prefixes])


def windows_products(db: Session) -> set[str]:
    """MSRC product names (lower-case) of every scanned Windows asset."""
    products: set[str] = set()
    for asset in db.scalars(select(Asset).where(Asset.os_release == WINDOWS)).all():
        products.update((asset.installed_packages or {}).keys())
    return products


def fleet_inventory(db: Session) -> tuple[dict[str, set[str]], set[str]]:
    """(os_release -> package names advisories would use, set of CPE 2.3 strings)."""
    packages: dict[str, set[str]] = defaultdict(set)
    cpes: set[str] = set()
    for asset in db.scalars(select(Asset)).all():
        if asset.os_release and asset.os_release != WINDOWS:
            names = asset.source_packages if asset.package_scheme == "deb" else asset.installed_packages
            packages[asset.os_release].update((names or {}).keys())
        for raw in asset.cpes or []:
            norm = normalize_cpe(raw)
            if norm:
                cpes.add(norm)
    return packages, cpes


def refresh_kev(db: Session, client: httpx.Client) -> int:
    kev = feeds.fetch_cisa_kev(client)
    existing = {row.cve_id: row for row in db.scalars(select(CveIntel)).all()}
    for cve_id, row in existing.items():
        if row.in_kev and cve_id not in kev:
            row.in_kev = False
    for cve_id, added in kev.items():
        row = existing.get(cve_id)
        if row is None:
            db.add(CveIntel(cve_id=cve_id, in_kev=True, kev_date_added=added))
        elif not row.in_kev:
            row.in_kev, row.kev_date_added = True, added
    return len(kev)


def store_advisories(db: Session, source: str, scope_filter, rows: Iterable[dict]) -> int:
    """Replace one slice of the advisory table (one release or one CPE product) atomically."""
    db.execute(delete(Advisory).where(Advisory.source == source, scope_filter))
    seen: set[tuple] = set()
    count = 0
    for row in rows:
        key = (row["advisory_id"], row["ecosystem"], row["package"], row["range_index"])
        if key in seen:
            continue
        seen.add(key)
        db.add(Advisory(**row))
        count += 1
    return count


def refresh_distro_advisories(db: Session, client: httpx.Client,
                              packages_by_release: dict[str, set[str]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for release, names in packages_by_release.items():
        osv_eco, prefixes = osv.ecosystem_prefixes(release)
        if not osv_eco:
            log.info("No distro advisory feed for %s; CPE matching only", release)
            continue
        scheme = osv.scheme_for(release)
        # Keep only packages the fleet actually runs; Ubuntu alone has ~80,000 records
        rows = (r for r in osv.download_and_parse(osv_eco, prefixes, scheme, client) if r["package"] in names)
        counts[release] = store_advisories(db, "osv", _ecosystem_scope(prefixes), rows)
    return counts


def refresh_windows_advisories(db: Session, client: httpx.Client, products: set[str]) -> int:
    if not products:
        return 0
    rows = msrc.fetch_windows_advisories(client, products, settings.msrc_months)
    return store_advisories(db, "msrc", Advisory.package.in_(list(products)), rows)


def refresh_cpe_advisories(db: Session, client: httpx.Client, cpes: set[str]) -> int:
    total = 0
    by_product: dict[str, list[str]] = defaultdict(list)
    for c in cpes:
        parsed = parse_cpe(c)
        if parsed and parsed.version:
            by_product[parsed.product_key].append(c)
    for product_key, product_cpes in by_product.items():
        rows: list[dict] = []
        for cpe in product_cpes:
            rows.extend(feeds.fetch_nvd_for_cpe(client, cpe))
        total += store_advisories(db, "nvd", Advisory.package == product_key, rows)
    return total


def refresh_epss(db: Session, client: httpx.Client) -> int:
    cves = set(db.scalars(select(Finding.cve_id).where(Finding.status == FindingStatus.OPEN)).all())
    if not cves:
        return 0
    scores = feeds.fetch_first_epss(client, cves)
    existing = {r.cve_id: r for r in db.scalars(select(CveIntel).where(CveIntel.cve_id.in_(cves))).all()}
    for cve_id, score in scores.items():
        row = existing.get(cve_id)
        if row is None:
            db.add(CveIntel(cve_id=cve_id, epss=score))
        else:
            row.epss = score
    return len(scores)


# --- Matching ----------------------------------------------------------------

def _to_range(a: Advisory) -> AdvisoryRange:
    return AdvisoryRange(
        advisory_id=a.advisory_id, cve_ids=a.cve_ids or [], package=a.package, scheme=a.scheme,
        introduced=a.introduced, introduced_inclusive=a.introduced_inclusive if a.introduced_inclusive is not None else True,
        fixed=a.fixed, last_affected=a.last_affected, versions=tuple(a.versions or ()), summary=a.summary or "",
        priority=a.distro_priority, cvss=a.cvss_score,
    )


class AdvisoryCache:
    """Advisory ranges for one evaluate cycle, read once & grouped by package.

    Without it, each Ubuntu host re-read the same rows: the scan benchmark's 145 hosts
    pulled 14,700 rows apiece from Postgres. Hosts on one release also share most
    package versions, so the range check for (scope, package, version) runs once.
    """

    def __init__(self, db: Session):
        self.db = db
        self._scopes: dict[tuple, dict[str, list[AdvisoryRange]]] = {}
        self._hits: dict[tuple, list[Match]] = {}

    def _load(self, key: tuple, where) -> dict[str, list[AdvisoryRange]]:
        scope = self._scopes.get(key)
        if scope is None:
            scope = defaultdict(list)
            for row in self.db.scalars(select(Advisory).where(*where)):
                scope[row.package].append(_to_range(row))
            self._scopes[key] = scope = dict(scope)
        return scope

    def match_packages(self, key: tuple, where, installed: dict[str, str]) -> list[Match]:
        scope = self._load(key, where)
        out: list[Match] = []
        for package, version in installed.items():
            ranges = scope.get(package)
            if not ranges:
                continue
            hit_key = (key, package, version)
            hits = self._hits.get(hit_key)
            if hits is None:
                hits = self._hits[hit_key] = match_packages({package: version}, ranges)
            out.extend(hits)
        return out

    def cpe_ranges(self, product_keys: set[str]) -> list[AdvisoryRange]:
        scope = self._load(("nvd",), (Advisory.source == "nvd",))
        return [r for k in product_keys for r in scope.get(k, ())]


def match_asset(db: Session, asset: Asset, cache: Optional[AdvisoryCache] = None) -> list[Match]:
    cache = cache or AdvisoryCache(db)
    matches: list[Match] = []
    if asset.os_release == WINDOWS:
        installed = asset.installed_packages or {}
        if installed:
            matches += cache.match_packages(("msrc",), (Advisory.source == "msrc",), installed)
    elif asset.os_release:
        _, prefixes = osv.ecosystem_prefixes(asset.os_release)
        installed = asset.source_packages if asset.package_scheme == "deb" else asset.installed_packages
        installed = installed or {}
        if prefixes and installed:
            matches += cache.match_packages(("osv", asset.os_release),
                                            (Advisory.source == "osv", _ecosystem_scope(prefixes)), installed)
    product_keys = {p.product_key for p in (parse_cpe(c) for c in asset.cpes or []) if p}
    if product_keys:
        matches += match_cpes(asset.cpes or [], cache.cpe_ranges(product_keys))
    return dedupe(matches)


def record_findings(db: Session, asset: Asset, matches: list[Match]) -> tuple[int, int]:
    """Upsert open findings and auto-resolve ones the latest scan no longer sees.
    Returns (open_count, newly_resolved_count)."""
    now = _now()
    current = {(m.cve_id, m.package_or_cpe): m for m in matches}
    existing = {(f.cve_id, f.package_or_cpe): f for f in
                db.scalars(select(Finding).where(Finding.asset_id == asset.id)).all()}
    seen_ids: list[int] = []
    for key, m in current.items():
        f = existing.get(key)
        if f is None:
            db.add(Finding(asset_id=asset.id, cve_id=m.cve_id, advisory_id=m.advisory_id,
                           package_or_cpe=m.package_or_cpe, installed_version=m.installed_version,
                           fixed_version=m.fixed_version, patch_available=m.patch_available,
                           distro_priority=m.priority, cvss_score=m.cvss, first_seen=now, last_seen=now))
        else:
            # Only touch rows that changed. Writing every field back made the second
            # benchmark cycle issue 639,000 UPDATEs when nothing had moved.
            fresh = (m.installed_version, m.fixed_version, m.patch_available, m.priority, m.cvss)
            if fresh != (f.installed_version, f.fixed_version, f.patch_available, f.distro_priority, f.cvss_score):
                (f.installed_version, f.fixed_version, f.patch_available,
                 f.distro_priority, f.cvss_score) = fresh
            if f.status == FindingStatus.RESOLVED:
                f.status, f.resolved_at = FindingStatus.OPEN, None
            seen_ids.append(f.id)
    resolved = 0
    for key, f in existing.items():
        if key not in current and f.status == FindingStatus.OPEN:
            f.status, f.resolved_at = FindingStatus.RESOLVED, now
            resolved += 1
    db.flush()
    if seen_ids:
        # One statement for "still there" instead of one UPDATE per finding
        db.execute(update(Finding).where(Finding.asset_id == asset.id, Finding.id.in_(seen_ids))
                   .values(last_seen=now).execution_options(synchronize_session=False))
        for key in current:
            f = existing.get(key)
            if f is not None:
                set_committed_value(f, "last_seen", now)
    return len(current), resolved


# --- Fleet alerts ------------------------------------------------------------

PRIORITY_RANK = {"negligible": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def alert_worthy(finding: Finding, intel: Optional[CveIntel]) -> bool:
    """Every finding is recorded, but not every one becomes an alert.

    A finding with a published fix always alerts: there's an action to take.
    One with no fix yet only alerts if attackers are using it (CISA KEV) or the
    distro rates it at least ALERT_UNFIXED_MIN_PRIORITY. Otherwise a fresh Ubuntu
    server raises ~3,000 alerts for deferred, low-priority issues no one can patch.
    """
    if finding.patch_available or (intel and intel.in_kev):
        return True
    threshold = PRIORITY_RANK.get(settings.alert_unfixed_min_priority, 3)
    return PRIORITY_RANK.get((finding.distro_priority or "").lower(), -1) >= threshold


def _first_sentence(text: str, limit: int = 110) -> str:
    text = re.sub(r"\s+", " ", text or "").strip()
    text = re.sub(r"^(Issue summary|Summary|Description):\s*", "", text, flags=re.I)
    text = re.split(r"(?<=[.!?])\s", text, maxsplit=1)[0].rstrip(".")
    if len(text) > limit:
        text = text[:limit].rsplit(" ", 1)[0] + "..."
    return text


def _package_label(package: str) -> str:
    """openssl stays openssl; NVD "openbsd:openssh" becomes openssh; Windows versions are dropped
    because the MSRC title already names the component."""
    if package.startswith("windows "):
        return ""
    if package.startswith("cpe:"):     # a full CPE ends in "*", which made headlines start "*:"
        cpe = parse_cpe(package)
        return cpe.product.replace("_", " ") if cpe else ""
    return package.split(":")[-1]


def alert_headline(packages: Iterable[str], summary: str, cve_id: str) -> str:
    labels = sorted({l for l in (_package_label(p) for p in packages) if l})
    sentence = _first_sentence(summary)
    if not sentence or sentence.upper().startswith(("CVE-", "UBUNTU-CVE")):
        sentence = f"known vulnerability {cve_id}"
    prefix = ", ".join(labels[:2]) + (f" +{len(labels) - 2}" if len(labels) > 2 else "")
    return (f"{prefix}: {sentence}" if prefix else sentence)[:255]


def rebuild_alerts(db: Session) -> list[tuple[FleetAlert, str]]:
    """Recompute every fleet alert from open findings.

    Returns (alert, reason) pairs that need a notification: a new alert, a reopened
    one, a severity increase, or a CVE newly added to CISA KEV. Unchanged alerts
    produce nothing, so a nightly rescan doesn't re-page anyone.
    """
    intel = {r.cve_id: r for r in db.scalars(select(CveIntel)).all()}
    # Plain columns, & only findings that can alert. Loading every open finding as an
    # ORM object (639,000 in the 145-host benchmark) ran the worker out of memory.
    threshold = PRIORITY_RANK.get(settings.alert_unfixed_min_priority, 3)
    alerting_priorities = [p for p, rank in PRIORITY_RANK.items() if rank >= threshold]
    kev_ids = [cve for cve, ci in intel.items() if ci.in_kev]
    rows = db.execute(
        select(Finding.cve_id, Finding.advisory_id, Finding.package_or_cpe, Finding.patch_available,
               Finding.distro_priority, Finding.cvss_score,
               Asset.id.label("asset_id"), Asset.site_id, Asset.role, Asset.internet_exposed, Asset.criticality)
        .join(Asset, Asset.id == Finding.asset_id)
        .where(Finding.status == FindingStatus.OPEN,
               or_(Finding.patch_available.is_(True), Finding.cve_id.in_(kev_ids),
                   func.lower(Finding.distro_priority).in_(alerting_priorities)))
    ).all()
    advisory_ids = {f.advisory_id for f in rows if f.advisory_id}
    summaries = {aid: summary for aid, summary in db.execute(
        select(Advisory.advisory_id, Advisory.summary).where(Advisory.advisory_id.in_(advisory_ids))
    ).all()} if advisory_ids else {}

    groups: dict[str, dict] = {}
    for finding in rows:
        asset = finding
        ci = intel.get(finding.cve_id)
        if not alert_worthy(finding, ci):
            continue
        role = asset.role.value if asset.role else "Unclassified Device"
        key = f"{finding.cve_id}::{role}"
        g = groups.setdefault(key, {"cve": finding.cve_id, "role": role, "sites": set(), "assets": set(),
                                    "score": 0.0, "severity": "LOW", "patch": True,
                                    "packages": set(), "summary": ""})
        g["packages"].add(finding.package_or_cpe)
        g["summary"] = g["summary"] or summaries.get(finding.advisory_id, "")
        score, severity = calculate_composite_risk_score(
            bool(ci and ci.in_kev), ci.epss if ci else 0.0, bool(asset.internet_exposed), asset.criticality or 5,
            vendor_severity=vendor_severity(finding.distro_priority, finding.cvss_score))
        g["sites"].add(asset.site_id)
        g["assets"].add(asset.asset_id)
        g["patch"] = g["patch"] and bool(finding.patch_available)
        if score > g["score"]:
            g["score"] = score
        if SEVERITY_RANK[severity] > SEVERITY_RANK[g["severity"]]:
            g["severity"] = severity

    existing = {a.dedup_key: a for a in db.scalars(select(FleetAlert)).all()}
    notify: list[tuple[FleetAlert, str]] = []
    for key, g in groups.items():
        ci = intel.get(g["cve"])
        in_kev = bool(ci and ci.in_kev)
        n_assets, n_sites = len(g["assets"]), len(g["sites"])
        title = (f"{g['cve']} affecting {n_assets} {g['role']}{'s' if n_assets != 1 else ''} "
                 f"across {n_sites} site{'s' if n_sites != 1 else ''}")
        alert = existing.get(key)
        if alert is None:
            alert = FleetAlert(dedup_key=key, cve_id=g["cve"], generic_asset_role=g["role"],
                               status=AlertStatus.NEW, title=title, severity=g["severity"])
            db.add(alert)
            reason = "new"
        else:
            reason = ""
            if alert.status == AlertStatus.RESOLVED:
                alert.status, reason = AlertStatus.NEW, "reopened"
            elif SEVERITY_RANK[g["severity"]] > SEVERITY_RANK.get(alert.severity, 0):
                reason = f"escalated {alert.severity} to {g['severity']}"
                if alert.status == AlertStatus.SNOOZED:
                    alert.status = AlertStatus.NEW
            elif in_kev and not alert.in_cisa_kev:
                reason = "added to CISA KEV"
        alert.title = title
        alert.headline = alert_headline(g["packages"], g["summary"], g["cve"])
        alert.packages = sorted(g["packages"])
        alert.affected_site_ids = sorted(g["sites"])
        alert.affected_asset_ids = sorted(g["assets"])
        alert.composite_risk_score = g["score"]
        alert.severity = g["severity"]
        alert.in_cisa_kev = in_kev
        alert.epss_score = ci.epss if ci else 0.0
        alert.patch_available = g["patch"]
        if reason:
            notify.append((alert, reason))

    for key, alert in existing.items():
        if key not in groups and alert.status != AlertStatus.RESOLVED:
            alert.status = AlertStatus.RESOLVED
            alert.affected_asset_ids, alert.affected_site_ids = [], []
    db.flush()
    return notify


def dispatch_tier(alert: FleetAlert) -> str:
    return determine_dispatch_tier(alert.severity, bool(alert.in_cisa_kev))


# --- Scanning ----------------------------------------------------------------

def _platform(asset: Asset) -> str:
    """Which read-only protocol fits: SNMPv3 for routers, WinRM when 5986 answers, else SSH."""
    if asset.role == AssetRole.STORE_ROUTER:
        return "snmp"
    ports = {p.get("port") if isinstance(p, dict) else p for p in (asset.open_ports or [])}
    return "winrm" if 5986 in ports else "ssh"


SHRINK_MIN_PREVIOUS = 50     # below this, a host can legitimately halve (a minimal container)
SHRINK_MAX_DROP = 0.5


def check_inventory_shrink(previous: int, new: int) -> None:
    """A host that listed 1,400 packages last night & 300 tonight is far likelier to be
    a cut-off read than a cleanup. Accepting it would auto-resolve its real findings,
    so the scan fails & the previous inventory stays until someone looks."""
    if previous >= SHRINK_MIN_PREVIOUS and new < previous * SHRINK_MAX_DROP:
        raise ValueError(f"package list shrank from {previous} to {new}; kept the previous inventory")


def scan_asset(db: Session, asset: Asset, vault=None, nmap_runner=None, inventory_runner=None,
               windows_runner=None, router_runner=None) -> Optional[str]:
    """Active + credentialed scan of one approved asset. Returns an error string or None.

    The runners are injectable so tests (and demo mode) never touch a real network.
    """
    from app.scanner.active_nmap import run_gated_active_scan
    from app.scanner.auth_readonly import collect_linux_inventory, collect_windows_inventory
    from app.scanner.snmp_readonly import collect_router_inventory

    nmap_runner = nmap_runner or run_gated_active_scan
    inventory_runner = inventory_runner or collect_linux_inventory
    windows_runner = windows_runner or collect_windows_inventory
    router_runner = router_runner or collect_router_inventory
    errors = []
    nmap_cpes: set[str] = set()
    try:
        result = nmap_runner(asset, settings.excluded_ips, settings.sensitive_vlans)
        asset.open_ports = result["open_ports"]
        nmap_cpes = {c for c in (normalize_cpe(x) for x in result["cpes"]) if c}
        asset.cpes = sorted(nmap_cpes)
        asset.banner_cpes = sorted(nmap_cpes)
    except Exception as exc:  # noqa: BLE001 - one failed host must not stop the fleet scan
        errors.append(f"nmap: {exc}")

    if asset.role in AUTH_ELIGIBLE_ROLES:
        platform = _platform(asset)
        try:
            if vault is None:
                from app.scanner.vault_client import ZoneVaultClient
                vault = ZoneVaultClient()
            if platform == "snmp":
                inv = router_runner(asset, vault)
                snmp_cpes = {c for c in (normalize_cpe(x) for x in inv.cpes) if c}
                asset.cpes = sorted(nmap_cpes | snmp_cpes)
                # A CPE the router itself reported over SNMPv3 is credentialed evidence
                asset.banner_cpes = sorted(nmap_cpes - snmp_cpes)
                asset.os_family = inv.description or asset.os_family
            elif platform == "winrm":
                inv = windows_runner(asset, vault)
                asset.os_release, asset.package_scheme = WINDOWS, "win"
                asset.os_family = inv.raw.get("ProductName") or "Windows"
                asset.installed_packages, asset.source_packages = {inv.product: inv.build}, {}
            else:
                inv = inventory_runner(asset, vault)
                check_inventory_shrink(len(asset.installed_packages or {}), len(inv.packages))
                asset.os_release, asset.package_scheme = inv.os_release, inv.scheme
                asset.os_family = inv.os_release or asset.os_family
                asset.installed_packages, asset.source_packages = inv.packages, inv.source_packages
            asset.auth_exception_reason = None
        except Exception as exc:  # noqa: BLE001
            errors.append(f"credentialed ({platform}): {exc}")
            asset.auth_exception_reason = f"Credentialed scan failed: {exc}"[:1000]

    asset.last_scan_at = _now()
    asset.last_scan_error = "; ".join(errors) or None
    return asset.last_scan_error


def evaluate_asset(db: Session, asset: Asset, cache: Optional[AdvisoryCache] = None) -> tuple[int, int]:
    return record_findings(db, asset, match_asset(db, asset, cache))


def evaluate_fleet(db: Session, checkpoint: Optional[Callable[[], None]] = None) -> int:
    """Match every asset against one shared AdvisoryCache. Returns the open finding count.

    checkpoint runs after each asset. The Celery task passes commit + expunge_all, so
    the session never holds the whole fleet's findings at once: at 145 Ubuntu hosts
    that was 639,000 Finding objects & the process was killed for lack of memory.
    """
    cache = AdvisoryCache(db)
    total = 0
    for asset_id in db.scalars(select(Asset.id).order_by(Asset.id)).all():
        asset = db.get(Asset, asset_id)
        total += evaluate_asset(db, asset, cache)[0]
        if checkpoint:
            checkpoint()
    return total


def scannable_assets(db: Session, site_id: Optional[str] = None) -> list[Asset]:
    # Meraki gear is read from the Dashboard API (app.meraki), never scanned: a scan
    # would overwrite its firmware CPE with whatever nmap guesses
    q = select(Asset).where(Asset.status == ApprovalStatus.APPROVED,
                            or_(Asset.os_family.is_(None), ~Asset.os_family.like("Cisco Meraki%")))
    if site_id is not None:
        q = q.where(Asset.site_id == site_id)
    return list(db.scalars(q.order_by(Asset.id)).all())


def scannable_sites(db: Session) -> list[str]:
    return list(db.scalars(select(Asset.site_id).where(Asset.status == ApprovalStatus.APPROVED)
                           .distinct().order_by(Asset.site_id)).all())


# --- AI remediation (optional) -----------------------------------------------

def remediate_alert(db: Session, alert: FleetAlert, advisor=None, proxy=None) -> bool:
    """Ask the LLM for remediation text, through the privacy proxy. Returns True if stored.

    Only public facts go out: role, OS release, package + version, CVE, and the public
    advisory text (redacted). Site IDs, IPs and hostnames stay in the proxy's local store.
    """
    from app.ai_advisor.advisor import SydneyAIAdvisor
    from app.privacy_proxy.proxy import AllowlistPrivacyProxy

    if not settings.llm_enabled:
        return False
    row = db.execute(
        select(Finding, Asset).join(Asset, Asset.id == Finding.asset_id)
        .where(Finding.cve_id == alert.cve_id, Finding.status == FindingStatus.OPEN,
               Asset.id.in_(alert.affected_asset_ids or [-1]))
        .limit(1)
    ).first()
    if row is None:
        return False
    finding, asset = row
    advisory = db.scalars(select(Advisory).where(Advisory.advisory_id == finding.advisory_id)).first()
    proxy = proxy or AllowlistPrivacyProxy()
    advisor = advisor or SydneyAIAdvisor()
    corr, request = proxy.sanitize_for_outbound({
        "site_ids": alert.affected_site_ids, "asset_ids": alert.affected_asset_ids,
        "hostnames": [asset.hostname] if asset.hostname else [], "ip_addresses": [asset.ip_address],
        "generic_asset_role": alert.generic_asset_role,
        "os_family": asset.os_release or asset.os_family or "unknown",
        "software_version": f"{finding.package_or_cpe.split(':')[4] if finding.package_or_cpe.startswith('cpe:') else finding.package_or_cpe} {finding.installed_version}"[:100],
        "cve_id": alert.cve_id,
        "public_advisory_text": (advisory.summary if advisory else "") or f"Public advisory {finding.advisory_id}",
        "patch_available": bool(finding.patch_available),
    })
    output = advisor.generate_remediation(request)
    alert.remediation_payload = proxy.rehydrate_response(corr, output.model_dump())
    return True
