"""Read the news sources, turn every entry into a plain-text item, and store new ones.

Feeds are XML from outside the network, so they're parsed with defusedxml (no entity
expansion, no external DTDs) and capped at 8 MB. Links that aren't http(s) are dropped
so a feed can't plant a javascript: URL in the dashboard.
"""
import html
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Callable, Optional
from urllib.parse import urlparse

import httpx
from defusedxml import ElementTree as ET
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import settings
from app.news.models import NewsItem, NewsSource

log = logging.getLogger("dcc.news")

KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    # CISA's own GitHub copy, used when cisa.gov doesn't answer
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
MAX_BYTES = 8 * 1024 * 1024
MAX_ITEMS_PER_READ = 60
SUMMARY_CHARS = 600
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


@dataclass(frozen=True)
class Source:
    id: str
    name: str
    kind: str          # "exploited" | "government" | "vendor" | "news"
    url: str
    home: str
    # Some feeds re-post every revision of an old advisory; this keeps only the first
    keep: Optional[Callable[[dict], bool]] = None


def _msrc_new_only(entry: dict) -> bool:
    # MSRC tags each item with Revision="1.0000000000" when first published and bumps it
    # for every later edit, most of which are typo fixes or acknowledgements
    rev = entry.get("revision")
    return rev is None or rev.startswith("1.0")


SOURCES: tuple[Source, ...] = (
    Source("cisa_kev", "CISA Known Exploited", "exploited", KEV_URLS[0],
           "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
    Source("cisa", "CISA advisories", "government", "https://www.cisa.gov/cybersecurity-advisories/all.xml",
           "https://www.cisa.gov/news-events/cybersecurity-advisories"),
    Source("acsc_alerts", "ASD's ACSC alerts", "government", "https://www.cyber.gov.au/rss/alerts",
           "https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories"),
    Source("acsc_advisories", "ASD's ACSC advisories", "government", "https://www.cyber.gov.au/rss/advisories",
           "https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories"),
    Source("cisco_psirt", "Cisco PSIRT", "vendor",
           "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
           "https://sec.cloudapps.cisco.com/security/center/publicationListing.x"),
    Source("msrc", "Microsoft MSRC", "vendor", "https://api.msrc.microsoft.com/update-guide/rss",
           "https://msrc.microsoft.com/update-guide/", keep=_msrc_new_only),
    Source("bleepingcomputer", "BleepingComputer", "news", "https://www.bleepingcomputer.com/feed/",
           "https://www.bleepingcomputer.com/"),
    Source("thehackernews", "The Hacker News", "news", "https://feeds.feedburner.com/TheHackersNews",
           "https://thehackernews.com/"),
    Source("securityweek", "SecurityWeek", "news", "https://www.securityweek.com/feed/",
           "https://www.securityweek.com/"),
    Source("krebs", "Krebs on Security", "news", "https://krebsonsecurity.com/feed/",
           "https://krebsonsecurity.com/"),
)
SOURCE_BY_ID = {s.id: s for s in SOURCES}


def enabled_sources() -> list[Source]:
    off = {s.strip() for s in settings.news_disabled_sources.split(",") if s.strip()}
    return [s for s in SOURCES if s.id not in off]


# --- text helpers --------------------------------------------------------------

_TAG = re.compile(r"<[^>]+>")
_SPACE = re.compile(r"\s+")


def plain_text(raw: Optional[str], limit: int = SUMMARY_CHARS) -> str:
    """HTML or escaped HTML -> one line of plain text, cut at a word boundary."""
    if not raw:
        return ""
    text = html.unescape(_TAG.sub(" ", html.unescape(raw)))
    text = _SPACE.sub(" ", _TAG.sub(" ", text)).strip()
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0]
    return cut.rstrip(".,;:") + "…"


def safe_url(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    raw = raw.strip()
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    return raw[:1024]


def cve_ids_in(*texts: Optional[str]) -> list[str]:
    found: dict[str, None] = {}
    for t in texts:
        for m in CVE_RE.findall(t or ""):
            found[m.upper()] = None
    return list(found)


def parse_date(raw: Optional[str]) -> Optional[datetime]:
    if not raw:
        return None
    raw = raw.strip()
    try:
        dt = parsedate_to_datetime(raw)            # RSS: "Wed, 16 Dec 2026 08:00:00 -0800"
    except (TypeError, ValueError, IndexError):
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))   # Atom / ISO 8601
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


# --- parsers -------------------------------------------------------------------

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child_text(el, *names: str) -> Optional[str]:
    for child in el:
        if _local(child.tag) in names and (child.text or "").strip():
            return child.text
    return None


def parse_feed(body: bytes) -> list[dict]:
    """RSS 2.0, RSS 1.0 (RDF) or Atom -> [{guid, title, url, summary, published, revision}]."""
    root = ET.fromstring(body)
    entries = [el for el in root.iter() if _local(el.tag) in ("item", "entry")]
    out = []
    for el in entries:
        title = plain_text(_child_text(el, "title"), 512)
        if not title:
            continue
        link = _child_text(el, "link")
        if not link:     # Atom puts the URL in an attribute; prefer rel="alternate"
            links = [c for c in el if _local(c.tag) == "link" and c.get("href")]
            pick = [c for c in links if c.get("rel", "alternate") == "alternate"] or links
            link = pick[0].get("href") if pick else None
        if link is None and el.get("{http://www.w3.org/1999/02/22-rdf-syntax-ns#}about"):
            link = el.get("{http://www.w3.org/1999/02/22-rdf-syntax-ns#}about")
        url = safe_url(link)
        guid = (_child_text(el, "guid", "id") or url or title).strip()[:512]
        summary_raw = _child_text(el, "description", "summary", "encoded", "content")
        published = parse_date(_child_text(el, "pubDate", "published", "updated", "date", "issued"))
        out.append({
            "guid": guid, "title": title, "url": url, "summary": plain_text(summary_raw),
            "summary_raw": summary_raw or "", "published": published, "revision": el.get("Revision"),
        })
    return out


def parse_kev(data: dict) -> list[dict]:
    """KEV catalog -> one item per CVE, dated the day CISA added it."""
    out = []
    for v in data.get("vulnerabilities", []):
        cve = v.get("cveID")
        if not cve:
            continue
        who = " ".join(x for x in (v.get("vendorProject"), v.get("product")) if x)
        name = v.get("vulnerabilityName") or "Known exploited vulnerability"
        summary = v.get("shortDescription") or ""
        if v.get("dueDate"):
            summary += f" US federal agencies must fix it by {v['dueDate']}."
        if (v.get("knownRansomwareCampaignUse") or "").lower() == "known":
            summary += " Used in ransomware campaigns."
        out.append({
            "guid": cve, "title": f"{cve}: {name}" if who.lower() in name.lower() else f"{cve}: {who}, {name}",
            "url": f"https://nvd.nist.gov/vuln/detail/{cve}", "summary": plain_text(summary),
            "summary_raw": "", "published": parse_date(v.get("dateAdded")), "revision": None,
        })
    return out


# --- fetch & store -------------------------------------------------------------

def _get(client: httpx.Client, url: str) -> bytes:
    with client.stream("GET", url, timeout=30) as resp:
        resp.raise_for_status()
        chunks, size = [], 0
        for chunk in resp.iter_bytes():
            size += len(chunk)
            if size > MAX_BYTES:
                raise ValueError(f"feed larger than {MAX_BYTES // (1024 * 1024)} MB")
            chunks.append(chunk)
        return b"".join(chunks)


def fetch_source(client: httpx.Client, source: Source) -> list[dict]:
    if source.id == "cisa_kev":
        import json

        last: Exception | None = None
        for url in KEV_URLS:
            try:
                return parse_kev(json.loads(_get(client, url)))
            except (httpx.HTTPError, ValueError) as exc:
                last = exc
        raise RuntimeError(f"KEV unavailable from cisa.gov and GitHub: {last}")
    entries = parse_feed(_get(client, source.url))
    return [e for e in entries if source.keep is None or source.keep(e)]


def store_items(db: Session, source: Source, entries: list[dict], now: datetime) -> int:
    """Insert new items, refresh edited ones. Returns how many were new."""
    cutoff = now - timedelta(days=settings.news_keep_days)
    fresh = [e for e in entries if (e["published"] or now) >= cutoff]
    fresh.sort(key=lambda e: e["published"] or now, reverse=True)
    fresh = fresh[:MAX_ITEMS_PER_READ] if source.id != "cisa_kev" else fresh
    existing = {i.guid: i for i in db.scalars(select(NewsItem).where(
        NewsItem.source == source.id, NewsItem.guid.in_([e["guid"] for e in fresh])))}
    new = 0
    for e in fresh:
        cves = cve_ids_in(e["title"], e["summary_raw"] or e["summary"])
        if source.id == "cisa_kev":
            cves = [e["guid"]]
        row = existing.get(e["guid"])
        if row is None:
            db.add(NewsItem(source=source.id, guid=e["guid"], title=e["title"], url=e["url"],
                            summary=e["summary"], cve_ids=cves, published_at=e["published"] or now,
                            fetched_at=now))
            new += 1
        else:
            row.title, row.url, row.summary, row.cve_ids = e["title"], e["url"], e["summary"], cves
    return new


def refresh(db: Session, client: httpx.Client, now: Optional[datetime] = None) -> dict:
    """Read every enabled source in parallel, store what's new, prune what's old.
    One source failing is recorded on that source and doesn't stop the rest."""
    now = now or datetime.now(timezone.utc)
    sources = enabled_sources()

    def read(src: Source):
        try:
            return src, fetch_source(client, src), None
        except Exception as exc:  # noqa: BLE001  (a feed can fail in any way; record it)
            return src, [], f"{type(exc).__name__}: {exc}"[:500]

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(read, sources))

    summary: dict = {"new": 0, "failed": []}
    for src, entries, error in results:
        state = db.get(NewsSource, src.id) or NewsSource(source=src.id)
        db.add(state)
        state.last_attempt = now
        if error:
            state.last_error = error
            summary["failed"].append(src.id)
            log.warning("News source %s failed: %s", src.id, error)
            continue
        added = store_items(db, src, entries, now)
        state.last_success, state.last_error, state.items_last_read = now, None, len(entries)
        summary["new"] += added
    db.execute(delete(NewsItem).where(NewsItem.published_at < now - timedelta(days=settings.news_keep_days)))
    return summary
