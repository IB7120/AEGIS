"""Minimal Cisco Meraki Dashboard API v1 client: only the calls AEGIS uses.

  GET  /organizations/{org}/networks
  GET  /organizations/{org}/devices                    (firmware, model, serial per device)
  GET  /organizations/{org}/devices/availabilities     (online/offline/alerting/dormant)
  PUT  /networks/{net}/clients/{mac}/policy            (quarantine and release)
  GET  /networks/{net}/clients/{mac}                   (which switch and port a client is on)
  GET  /devices/{serial}/clients                       (who else shares that port)
  GET  /devices/{serial}/switch/ports/{port}           (port type and current VLAN)
  PUT  /devices/{serial}/switch/ports/{port}           (VLAN change and revert)

Paging follows the Link: rel=next header. A 429 waits for Retry-After, as Meraki asks.
"""
import time
from typing import Iterator, Optional
from urllib.parse import quote, urlsplit

import httpx


class MerakiError(RuntimeError):
    pass


class MerakiClient:
    def __init__(self, api_key: str, base_url: str = "https://api.meraki.com/api/v1",
                 http: Optional[httpx.Client] = None, max_retries: int = 3):
        if not api_key:
            raise MerakiError("MERAKI_API_KEY is not set")
        if urlsplit(base_url).scheme != "https":
            raise MerakiError("MERAKI_BASE_URL must be https: the API key travels in every request")
        self.base_url = base_url.rstrip("/")
        host = urlsplit(self.base_url).hostname or ""
        # api.meraki.com pages onward to shard hosts such as n123.meraki.com; allow the same
        # registered domain, nothing else
        self._domain = ".".join(host.split(".")[-2:])
        self.http = http or httpx.Client(timeout=30)
        self.headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json"}
        self.max_retries = max_retries

    def _request(self, method: str, url: str, **kw) -> httpx.Response:
        if not url.startswith("http"):
            url = self.base_url + url
        for attempt in range(self.max_retries + 1):
            r = self.http.request(method, url, headers=self.headers, **kw)
            if r.status_code == 429 and attempt < self.max_retries:
                time.sleep(min(float(r.headers.get("Retry-After", "1")), 30))
                continue
            if r.status_code >= 400:
                raise MerakiError(f"Meraki {method} {url.split('?')[0]} -> {r.status_code}: {r.text[:300]}")
            return r
        raise MerakiError("Meraki rate limit: retries used up")

    def _trusted(self, url: str) -> bool:
        parts = urlsplit(url)
        host = parts.hostname or ""
        return parts.scheme == "https" and (host == self._domain or host.endswith("." + self._domain))

    def _pages(self, path: str, params: dict) -> Iterator[dict]:
        r = self._request("GET", path, params=params)
        while True:
            yield from r.json()
            nxt = r.links.get("next", {}).get("url")
            if not nxt:
                return
            # The Link header comes from the response. Following it to any other host would
            # hand that host the API key in the Authorization header.
            if not self._trusted(nxt):
                raise MerakiError(f"Refusing to follow a paging link off {self._domain}: {urlsplit(nxt).hostname}")
            r = self._request("GET", nxt)

    def networks(self, org_id: str) -> list[dict]:
        return list(self._pages(f"/organizations/{org_id}/networks", {"perPage": 1000}))

    def devices(self, org_id: str) -> list[dict]:
        return list(self._pages(f"/organizations/{org_id}/devices", {"perPage": 1000}))

    def set_client_policy(self, network_id: str, mac: str, policy: str,
                          group_policy_id: Optional[str] = None) -> dict:
        body = {"devicePolicy": policy}
        if group_policy_id:
            body["groupPolicyId"] = group_policy_id
        return self._request("PUT", f"/networks/{network_id}/clients/{mac.lower()}/policy", json=body).json()

    def availabilities(self, org_id: str, product_types: Optional[list[str]] = None) -> list[dict]:
        params: dict = {"perPage": 1000}
        if product_types:
            params["productTypes[]"] = product_types
        return list(self._pages(f"/organizations/{org_id}/devices/availabilities", params))

    def network_client(self, network_id: str, mac: str) -> dict:
        return self._request("GET", f"/networks/{network_id}/clients/{quote(mac.lower(), safe='')}").json()

    def device_clients(self, serial: str, timespan: int = 86400) -> list[dict]:
        return self._request("GET", f"/devices/{quote(serial, safe='')}/clients",
                             params={"timespan": timespan}).json()

    def switch_port(self, serial: str, port_id: str) -> dict:
        return self._request("GET", self._port_path(serial, port_id)).json()

    def set_switch_port_vlan(self, serial: str, port_id: str, vlan: int) -> dict:
        return self._request("PUT", self._port_path(serial, port_id), json={"vlan": int(vlan)}).json()

    @staticmethod
    def _port_path(serial: str, port_id: str) -> str:
        # Serials and port IDs come back from Meraki itself, but they still go into a URL path
        return f"/devices/{quote(serial, safe='')}/switch/ports/{quote(str(port_id), safe='')}"
