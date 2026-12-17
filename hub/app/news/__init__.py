"""Vulnerability news: new security advisories and reporting from a fixed list of
reputable sources, read every 30 minutes, with each item checked against the fleet.

Two kinds of match:
- the item names a CVE that AEGIS has already found open on a device (strong), and
- the item names a product the fleet runs, such as Meraki, Windows or OpenSSH (a lead
  to read, not a finding: news text doesn't say which versions are hit).

AEGIS only reads these feeds. Nothing here changes an alert or a device.
"""
