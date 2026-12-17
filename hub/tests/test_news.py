"""Vulnerability news: parsing real and sample feeds, storing, pruning, and matching
items against the demo fleet."""
import json
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest
from defusedxml import EntitiesForbidden

from app import demo
from app.news import feeds
from app.news.matching import annotate, fleet_terms
from app.news.models import NewsItem, NewsSource

FIX = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 17, 6, 0, tzinfo=timezone.utc)


def _transport(overrides: dict[str, tuple[int, bytes]] | None = None) -> httpx.MockTransport:
    rss = (FIX / "news_rss_sample.xml").read_bytes()
    bodies = {s.url: (200, rss) for s in feeds.SOURCES if s.kind == "news"}
    bodies.update({
        feeds.KEV_URLS[0]: (200, (FIX / "kev_2026_dec_sample.json").read_bytes()),
        feeds.SOURCE_BY_ID["msrc"].url: (200, (FIX / "msrc_rss_2026_dec_sample.xml").read_bytes()),
        feeds.SOURCE_BY_ID["acsc_alerts"].url: (200, (FIX / "news_atom_sample.xml").read_bytes()),
        feeds.SOURCE_BY_ID["acsc_advisories"].url: (200, b"<rss version='2.0'><channel></channel></rss>"),
        feeds.SOURCE_BY_ID["cisa"].url: (503, b"busy"),
        feeds.SOURCE_BY_ID["cisco_psirt"].url: (200, b"<rss version='2.0'><channel></channel></rss>"),
    })
    bodies.update(overrides or {})

    def handler(request: httpx.Request) -> httpx.Response:
        code, body = bodies.get(str(request.url), (404, b"not found"))
        return httpx.Response(code, content=body)

    return httpx.MockTransport(handler)


def _refresh(db, **kw):
    with httpx.Client(transport=_transport(**kw)) as client:
        return feeds.refresh(db, client, now=NOW)


# --- parsing -------------------------------------------------------------------

def test_msrc_keeps_first_publications_only():
    entries = feeds.parse_feed((FIX / "msrc_rss_2026_dec_sample.xml").read_bytes())
    assert len(entries) == 10
    kept = [e for e in entries if feeds.SOURCE_BY_ID["msrc"].keep(e)]
    # Revision 1.0 only: two new Chromium CVEs; the 1.1, 2.0 & 3.0 re-posts are edits
    assert [e["guid"] for e in kept] == ["CVE-2026-134401", "CVE-2026-126882"]
    assert kept[0]["url"] == "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-134401"
    assert kept[0]["published"] == datetime(2026, 12, 16, 16, 0, tzinfo=timezone.utc)


def test_kev_items_are_dated_by_catalog_addition():
    items = feeds.parse_kev(json.loads((FIX / "kev_2026_dec_sample.json").read_text()))
    by = {i["guid"]: i for i in items}
    asa = by["CVE-2026-131524"]
    assert asa["published"] == datetime(2026, 12, 16, tzinfo=timezone.utc)
    assert asa["title"].startswith("CVE-2026-131524: Cisco Secure Firewall")
    assert "by 2026-12-19" in asa["summary"]
    assert asa["url"] == "https://nvd.nist.gov/vuln/detail/CVE-2026-131524"


def test_rss_strips_html_and_drops_unsafe_links():
    entries = feeds.parse_feed((FIX / "news_rss_sample.xml").read_bytes())
    first = entries[0]
    assert first["summary"].startswith("Honeypots logged a jump in probes for sshd builds")
    assert "<" not in first["summary"] and "&amp;" not in first["summary"]
    phishing = entries[2]
    assert phishing["url"] is None          # javascript: link never reaches the dashboard


def test_atom_uses_alternate_link_and_html_summary():
    [e] = feeds.parse_feed((FIX / "news_atom_sample.xml").read_bytes())
    assert e["url"] == "https://alerts.example.gov/2026-77"
    assert e["guid"] == "urn:example:alerts:2026-77"
    assert e["summary"] == "Patch CVE-2023-4911 now. It is on the KEV list."
    assert feeds.cve_ids_in(e["title"], e["summary_raw"]) == ["CVE-2023-4911"]


def test_entity_expansion_is_refused():
    bomb = b"""<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]>
    <rss><channel><item><title>&b;</title></item></channel></rss>"""
    with pytest.raises(EntitiesForbidden):
        feeds.parse_feed(bomb)


def test_plain_text_cuts_on_a_word():
    text = feeds.plain_text("word " * 200, limit=50)
    assert len(text) <= 51 and text.endswith("…") and not text.endswith(" …")


# --- refresh -------------------------------------------------------------------

def test_refresh_stores_prunes_and_records_failures(session_factory):
    with session_factory() as db:
        result = _refresh(db)
        db.commit()
        assert result["failed"] == ["cisa"]
        cisa = db.get(NewsSource, "cisa")
        assert cisa.last_success is None and "503" in cisa.last_error
        assert db.get(NewsSource, "msrc").last_error is None
        titles = {i.title for i in db.query(NewsItem)}
        assert "Old story that should be pruned" not in titles      # older than news_keep_days
        # CVE-2023-4911 joined KEV in 2023: past the 45-day window, so not a news item
        assert db.query(NewsItem).filter_by(source="cisa_kev").count() == 4
        assert db.query(NewsItem).filter_by(source="msrc").count() == 2
        assert db.query(NewsItem).filter_by(source="bleepingcomputer").count() == 3
        first_total = db.query(NewsItem).count()

        again = _refresh(db)            # same feeds again: nothing new, no duplicates
        db.commit()
        assert again["new"] == 0 and db.query(NewsItem).count() == first_total


def test_disabled_source_is_not_read(session_factory, monkeypatch):
    monkeypatch.setattr(feeds.settings, "news_disabled_sources", "krebs, thehackernews")
    with session_factory() as db:
        _refresh(db)
        db.commit()
        assert db.query(NewsItem).filter_by(source="krebs").count() == 0
        assert db.get(NewsSource, "krebs") is None


def test_oversized_feed_is_refused(session_factory, monkeypatch):
    monkeypatch.setattr(feeds, "MAX_BYTES", 1000)
    with session_factory() as db:
        result = _refresh(db)
        assert "msrc" in result["failed"]
        assert "larger than" in db.get(NewsSource, "msrc").last_error


# --- matching against the demo fleet -------------------------------------------

def test_fleet_terms_from_demo(session_factory):
    with session_factory() as db:
        demo.seed(db)
        labels = {t.label for t in fleet_terms(db)}
    assert {"Ubuntu", "glibc", "OpenSSH", "OpenSSL", "sudo", "Cisco Meraki", "Windows",
            "SentinelOne", "NinjaOne"} <= labels


def test_items_matched_to_open_findings_and_products(session_factory):
    with session_factory() as db:
        demo.seed(db)
        _refresh(db)
        db.commit()
        items = {i["title"]: i for i in annotate(db, db.query(NewsItem).all())}

    openssh = items["Attackers scan for unpatched OpenSSH servers hit by regreSSHion (CVE-2024-6387)"]
    assert openssh["relevance"] == "fleet"
    assert openssh["fleet"]["cves"] == ["CVE-2024-6387"] and openssh["fleet"]["devices"] >= 2
    assert "DEMO-HO" in openssh["fleet"]["sites"]
    assert "OpenSSH" in [p["label"] for p in openssh["products"]]

    glibc = items["Critical vulnerability in glibc affecting Linux systems"]
    assert glibc["relevance"] == "fleet" and glibc["kev_cves"] == ["CVE-2023-4911"]

    meraki = items["Cisco fixes AnyConnect flaw in Meraki MX appliances"]
    assert meraki["relevance"] == "product" and meraki["fleet"] is None
    assert meraki["products"][0]["label"] == "Cisco Meraki"

    phishing = items["Phishing kit targets airline loyalty accounts"]
    assert phishing["relevance"] == "none" and phishing["url"] is None


def test_news_api(admin):
    with admin.session_factory() as db:
        demo.seed(db)
        _refresh(db)
        # The API filters by "last N days" from the real clock; pin items to now
        for item in db.query(NewsItem):
            item.published_at = datetime.now(timezone.utc)
        db.commit()

    body = admin.get("/api/v1/news").json()
    assert body["total"] == len(body["items"]) > 5
    assert {s["id"] for s in body["sources"]} == {s.id for s in feeds.SOURCES}
    assert any(w["label"] == "OpenSSH" for w in body["watching"])

    fleet = admin.get("/api/v1/news", params={"relevance": "fleet"}).json()["items"]
    assert fleet and all(i["fleet"] for i in fleet)
    only_kev = admin.get("/api/v1/news", params={"source": "cisa_kev"}).json()["items"]
    assert {i["source"] for i in only_kev} == {"cisa_kev"}
    assert all(i["kev_cves"] == i["cve_ids"] for i in only_kev)
    found = admin.get("/api/v1/news", params={"q": "meraki"}).json()["items"]
    assert found and all("meraki" in (i["title"] + i["summary"]).lower() for i in found)


def test_news_api_needs_login(client):
    assert client.get("/api/v1/news").status_code == 401
    assert client.post("/api/v1/news/refresh").status_code == 401


def test_refresh_endpoint_cooldown(admin, monkeypatch):
    calls = []
    monkeypatch.setattr(feeds, "refresh", lambda db, client, now: calls.append(now) or
                        (db.add(NewsSource(source="msrc", last_attempt=now)), {"new": 0, "failed": []})[1])
    assert admin.post("/api/v1/news/refresh").status_code == 200
    assert admin.post("/api/v1/news/refresh").status_code == 429
    assert len(calls) == 1
