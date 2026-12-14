import csv
import io
import paramiko
import winrm
from typing import Dict, List
from app.database import Asset, AssetRole
from app.gatekeeper.classifier import AUTH_ELIGIBLE_ROLES
from app.scanner.vault_client import ZoneVaultClient

# Strict allowlist of non-destructive, read-only commands
ALLOWED_SSH_COMMANDS = {
    "dpkg": "dpkg-query -W -f='${Package}=${Version}\n'",
    "rpm": "rpm -qa --qf '%{NAME}=%{VERSION}-%{RELEASE}\n'",
    "os_release": "cat /etc/os-release",
}

ALLOWED_WINRM_PS = (
    "Get-HotFix | Select-Object HotFixID,InstalledOn | ConvertTo-Json -Compress"
)


class ReadOnlyScopeError(PermissionError):
    """Raised if authenticated scanning is attempted on an out-of-scope asset."""


def fetch_ssh_packages_readonly(asset: Asset, vault: ZoneVaultClient, zone: str) -> Dict[str, str]:
    if asset.role not in AUTH_ELIGIBLE_ROLES:
        raise ReadOnlyScopeError(f"Asset role {asset.role} is not eligible for credentialed scanning.")

    creds = vault.get_readonly_credential(zone=zone, protocol="ssh")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.load_system_host_keys()

    packages: Dict[str, str] = {}
    try:
        client.connect(
            hostname=asset.ip_address,
            username=creds["username"],
            pkey=paramiko.RSAKey.from_private_key(io.StringIO(creds["private_key"])),
            timeout=8,
            allow_agent=False,
            look_for_keys=False,
        )
        # Non-interactive exec_command only; no invoke_shell()
        _, stdout, _ = client.exec_command(ALLOWED_SSH_COMMANDS["dpkg"], timeout=10)
        output = stdout.read().decode("utf-8", errors="ignore")
        if not output.strip():
            _, stdout, _ = client.exec_command(ALLOWED_SSH_COMMANDS["rpm"], timeout=10)
            output = stdout.read().decode("utf-8", errors="ignore")

        for line in output.splitlines():
            if "=" in line:
                pkg, ver = line.split("=", 1)
                packages[pkg.strip()] = ver.strip()
    finally:
        client.close()
    return packages


def fetch_windows_hotfixes_readonly(asset: Asset, vault: ZoneVaultClient, zone: str) -> str:
    if asset.role not in AUTH_ELIGIBLE_ROLES:
        raise ReadOnlyScopeError(f"Asset role {asset.role} is not eligible for credentialed scanning.")
    creds = vault.get_readonly_credential(zone=zone, protocol="winrm")
    session = winrm.Session(
        f"https://{asset.ip_address}:5986/wsman",
        auth=(creds["username"], creds["password"]),
        transport="ntlm",
        server_cert_validation="validate",
    )
    res = session.run_ps(ALLOWED_WINRM_PS)
    return res.std_out.decode("utf-8", errors="ignore")


def generate_pci_exception_log_csv(assets: List[Asset]) -> str:
    """
    Generates a PCI DSS v4.0.1 Requirement 11.3.1.2 Authenticated Scan Exception Log
    for all unauthenticated assets (workstations, printers, BYOD, excluded legacy).
    """
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Site ID", "Asset IP", "MAC Address", "Asset Role",
        "Scan Status", "Credentialed Scan Eligible", "PCI 11.3.1.2 Exception Justification"
    ])
    for asset in assets:
        if not asset.auth_scan_eligible:
            writer.writerow([
                asset.site_id,
                asset.ip_address,
                asset.mac_address,
                asset.role.value,
                asset.status.value,
                "NO",
                asset.auth_exception_reason or "Non-critical endpoint; unauthenticated passive/network monitoring applied.",
            ])
    return buf.getvalue()
