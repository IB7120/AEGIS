"""Stored news items and the last read of each feed."""
from sqlalchemy import JSON, Column, DateTime, Integer, String, Text, UniqueConstraint

from app.database import Base, _utcnow


class NewsItem(Base):
    __tablename__ = "news_items"
    __table_args__ = (UniqueConstraint("source", "guid", name="uq_news_item"),)

    id = Column(Integer, primary_key=True)
    source = Column(String(32), index=True, nullable=False)     # feed ID from app.news.feeds.SOURCES
    guid = Column(String(512), nullable=False)                   # the feed's own ID, or the link
    title = Column(String(512), nullable=False)
    url = Column(String(1024), nullable=True)                    # http(s) only; anything else is dropped
    summary = Column(Text, default="")                           # plain text, HTML stripped
    cve_ids = Column(JSON, default=list)                         # CVE IDs named in the title or summary
    published_at = Column(DateTime(timezone=True), index=True, nullable=False)
    fetched_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class NewsSource(Base):
    """One row per feed: when AEGIS last read it, and why it failed if it did."""
    __tablename__ = "news_sources"

    source = Column(String(32), primary_key=True)
    last_attempt = Column(DateTime(timezone=True), nullable=True)
    last_success = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)
    items_last_read = Column(Integer, default=0)
