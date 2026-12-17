"""One row per device per vendor console, as last read from that console's API."""
from sqlalchemy import JSON, Column, DateTime, Integer, String, UniqueConstraint

from app.database import Base, _utcnow

SOURCES = ("sentinelone", "ninjaone")


class VendorDevice(Base):
    __tablename__ = "vendor_devices"
    __table_args__ = (UniqueConstraint("source", "external_id", name="uq_vendor_device"),)

    id = Column(Integer, primary_key=True)
    source = Column(String(32), index=True, nullable=False)        # "sentinelone" | "ninjaone"
    external_id = Column(String(128), nullable=False)              # the vendor's own device/agent ID
    site_id = Column(String(64), index=True, nullable=False)       # mapped to the AEGIS store
    hostname = Column(String(255), nullable=True)
    mac_address = Column(String(17), index=True, nullable=True)
    # SentinelOne: network_status, agent_version, infected, os
    # NinjaOne: os, patches = [{"kb": "5041580", "status": "FAILED", "since": ISO date}]
    data = Column(JSON, default=dict)
    last_seen = Column(DateTime(timezone=True), nullable=True)     # vendor's last check-in
    pulled_at = Column(DateTime(timezone=True), default=_utcnow)   # when AEGIS read it
