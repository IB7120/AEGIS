import nmap
from typing import Iterable
from app.database import ApprovalStatus, Asset
from app.gatekeeper.classifier import is_ip_excluded

# HARD SECURITY GUARDRAIL: Print ports can NEVER be probed
FORBIDDEN_PRINT_PORTS = {9100, 515, 631}


class GatekeeperViolationError(PermissionError):
    """Raised when an active scan is attempted on an unapproved, excluded, or passive-only asset."""


def build_safe_nmap_arguments(requested_ports: str = "1-1024,3389,5432,5986,8080,8443") -> str:
    """
    Constructs rate-limited (-T2) Nmap arguments with NO exploit scripts
    and permanently excludes print ports 9100, 515, and 631.
    """
    excluded = ",".join(str(p) for p in sorted(FORBIDDEN_PRINT_PORTS))
    return (
        # --host-timeout: one unresponsive host gives up after 15 minutes instead of
        # holding up the rest of its store
        f"-sT -sV --version-intensity 2 -T2 --max-rate 20 --host-timeout 15m "
        f"-p {requested_ports} --exclude-ports {excluded}"
    )


def run_gated_active_scan(
    asset: Asset,
    excluded_ips: Iterable[str],
    sensitive_vlans: Iterable[int],
    requested_ports: str = "1-1024,3389,5432,5986,8080,8443",
) -> dict:
    # Enforce Default-Deny & Legacy Protections before invoking Nmap
    if asset.status != ApprovalStatus.APPROVED:
        raise GatekeeperViolationError(
            f"Active scan blocked for {asset.ip_address}: status is {asset.status.value} (must be APPROVED)."
        )
    if is_ip_excluded(asset.ip_address, excluded_ips):
        raise GatekeeperViolationError(f"Active scan blocked: {asset.ip_address} is in EXCLUDED_IPS.")
    if asset.vlan_id is not None and asset.vlan_id in set(sensitive_vlans):
        raise GatekeeperViolationError(f"Active scan blocked: VLAN {asset.vlan_id} is in SENSITIVE_VLANS.")

    args = build_safe_nmap_arguments(requested_ports)
    scanner = nmap.PortScanner()
    scanner.scan(hosts=asset.ip_address, arguments=args)

    open_ports = []
    cpes = []
    if asset.ip_address in scanner.all_hosts():
        host = scanner[asset.ip_address]
        for proto in host.all_protocols():
            for port, info in host[proto].items():
                if int(port) in FORBIDDEN_PRINT_PORTS:
                    continue
                if info.get("state") == "open":
                    open_ports.append({
                        "port": int(port),
                        "protocol": proto,
                        "service": info.get("name", ""),
                        "product": info.get("product", ""),
                        "version": info.get("version", ""),
                    })
                    if info.get("cpe"):
                        cpes.append(info["cpe"])

    return {"open_ports": open_ports, "cpes": list(set(cpes))}
