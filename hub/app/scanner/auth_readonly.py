import csv
import io
import json
import paramiko
import winrm
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from app.database import ApprovalStatus, Asset, AssetRole
from app.gatekeeper.classifier import AUTH_ELIGIBLE_ROLES
from app.scanner.vault_client import ZoneVaultClient

# Strict allowlist of non-destructive, read-only commands
ALLOWED_SSH_COMMANDS = {
    # binary package, binary version, source package, source version (advisories name source packages)
    "dpkg": "dpkg-query -W -f='${binary:Package}=${Version}=${source:Package}=${source:Version}\n'",
    "rpm": "rpm -qa --qf '%{NAME}=%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n'",
    "os_release": "cat /etc/os-release",
}

# Vault path zone for each credentialed role
ROLE_TO_ZONE = {
    AssetRole.HEAD_OFFICE_SERVER: "head-office-servers",
    AssetRole.STORE_ROUTER: "store-routers",
    AssetRole.POS_BOH: "pos-boh",
    AssetRole.WORKSTATION: "workstations",
}

# One fixed, read-only PowerShell line: registry values that identify the OS build.
# Get-HotFix isn't used because cumulative updates make the build number the better signal.
ALLOWED_WINRM_PS = (
    "$k = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'; "
    "[pscustomobject]@{ProductName=$k.ProductName; DisplayVersion=$k.DisplayVersion; "
    "ReleaseId=$k.ReleaseId; CurrentBuild=$k.CurrentBuild; UBR=$k.UBR; "
    "InstallationType=$k.InstallationType; Arch=$env:PROCESSOR_ARCHITECTURE} | ConvertTo-Json -Compress"
)


class ReadOnlyScopeError(PermissionError):
    """Raised if authenticated scanning is attempted on an out-of-scope asset."""


@dataclass
class LinuxInventory:
    os_release: Optional[str]                 # "ubuntu-22.04", "debian-12", "rhel-9", ...
    scheme: Optional[str]                     # "deb" or "rpm"
    packages: Dict[str, str] = field(default_factory=dict)         # binary name -> version
    source_packages: Dict[str, str] = field(default_factory=dict)  # deb source -> source version


def parse_os_release(text: str) -> Optional[str]:
    values = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            values[k.strip()] = v.strip().strip('"').strip("'")
    distro = values.get("ID", "").lower()
    version = values.get("VERSION_ID", "")
    if not distro or not version:
        return None
    if distro in {"rhel", "rocky", "almalinux", "centos"}:
        version = version.split(".")[0]
    return f"{distro}-{version}"


def parse_dpkg_output(output: str) -> tuple[Dict[str, str], Dict[str, str]]:
    binaries: Dict[str, str] = {}
    sources: Dict[str, str] = {}
    for line in output.splitlines():
        parts = line.strip().split("=")
        if len(parts) != 4 or not parts[0] or not parts[1]:
            continue
        name, ver, src, src_ver = parts
        binaries[name.split(":")[0]] = ver
        sources[(src or name).split(" ")[0]] = src_ver or ver
    return binaries, sources


def parse_rpm_output(output: str) -> Dict[str, str]:
    packages: Dict[str, str] = {}
    for line in output.splitlines():
        if "=" in line:
            name, ver = line.strip().split("=", 1)
            if name and ver:
                packages[name] = ver
    return packages


def load_private_key(text: str) -> paramiko.PKey:
    """Accepts Ed25519, ECDSA or RSA keys (the original code only took RSA)."""
    errors = []
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(text))
        except (paramiko.SSHException, ValueError) as exc:
            errors.append(f"{cls.__name__}: {exc}")
    raise ValueError("Unsupported or invalid SSH private key: " + "; ".join(errors))


def _ssh_client(asset: Asset, creds: dict) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.load_system_host_keys()
    known_hosts = creds.get("known_hosts")
    if known_hosts:
        # Host keys are provisioned in Vault alongside the credential, never trusted on first use
        for line in known_hosts.splitlines():
            entry = paramiko.hostkeys.HostKeyEntry.from_line(line)
            if entry:
                for name in entry.hostnames:
                    client.get_host_keys().add(name, entry.key.get_name(), entry.key)
    pkey = load_private_key(creds["private_key"])
    client.connect(
        hostname=asset.ip_address,
        username=creds["username"],
        pkey=pkey,
        timeout=8,
        allow_agent=False,
        look_for_keys=False,
    )
    return client


MAX_COMMAND_OUTPUT = 32 * 1024 * 1024   # a full dpkg list is ~200 KB; anything near this is wrong


def _run(client: paramiko.SSHClient, key: str) -> tuple[int, str]:
    """Non-interactive exec_command of an allowlisted command only; no invoke_shell().

    Returns (exit status, stdout). stderr is drained so a chatty command can't stall
    the channel, & the exit status is checked by the caller, because a dropped
    connection mid-read used to look like a short but valid package list.
    """
    _, stdout, stderr = client.exec_command(ALLOWED_SSH_COMMANDS[key], timeout=30)
    out = stdout.read(MAX_COMMAND_OUTPUT + 1)
    if len(out) > MAX_COMMAND_OUTPUT:
        raise RuntimeError(f"{key}: output over {MAX_COMMAND_OUTPUT // (1024 * 1024)} MB, refusing to parse")
    stderr.read(64 * 1024)
    status = stdout.channel.recv_exit_status()
    return status, out.decode("utf-8", errors="ignore")


def inventory_from_outputs(os_text: tuple[int, str], dpkg: tuple[int, str],
                           rpm: Optional[tuple[int, str]]) -> LinuxInventory:
    """Turn the three command results into an inventory, or raise.

    Raising matters: scan_asset keeps the previous inventory on an error, while an
    empty or half-read inventory would auto-resolve every open finding on the host.
    """
    status, text = os_text
    os_release = parse_os_release(text) if status == 0 else None
    if not os_release:
        raise ValueError("/etc/os-release is unreadable or has no ID/VERSION_ID")
    status, out = dpkg
    if status == 0 and out.strip():
        binaries, sources = parse_dpkg_output(out)
        if not binaries:
            raise ValueError(f"dpkg-query output didn't parse: {out[:120]!r}")
        return LinuxInventory(os_release, "deb", binaries, sources)
    if status == 0 and not out.strip():
        raise ValueError("dpkg-query ran but listed no packages")
    if rpm is not None:
        status, out = rpm
        if status == 0 and out.strip():
            packages = parse_rpm_output(out)
            if not packages:
                raise ValueError(f"rpm output didn't parse: {out[:120]!r}")
            return LinuxInventory(os_release, "rpm", packages, {})
    raise ValueError(f"No dpkg or rpm package list on {os_release}")


def collect_linux_inventory(asset: Asset, vault: ZoneVaultClient) -> LinuxInventory:
    """Read-only: runs at most three allowlisted commands and nothing else."""
    if asset.role not in AUTH_ELIGIBLE_ROLES:
        raise ReadOnlyScopeError(f"Asset role {asset.role} is not eligible for credentialed scanning.")
    creds = vault.get_readonly_credential(zone=ROLE_TO_ZONE[asset.role], protocol="ssh")
    client = _ssh_client(asset, creds)
    try:
        os_text = _run(client, "os_release")
        dpkg = _run(client, "dpkg")
        rpm = None if dpkg[0] == 0 else _run(client, "rpm")   # 127 = no dpkg-query on this host
        return inventory_from_outputs(os_text, dpkg, rpm)
    finally:
        client.close()


@dataclass
class WindowsInventory:
    product: Optional[str]          # MSRC product name, lower-case
    build: Optional[str]            # "19045.7846"
    raw: dict = field(default_factory=dict)


def parse_windows_inventory(output: str) -> WindowsInventory:
    """Takes the last JSON object line, so a profile banner, a BOM or blank lines
    around ConvertTo-Json's output don't break the scan."""
    from app.threat_intel.msrc import installed_build, product_name
    text = output.lstrip("\ufeff").strip()
    candidates = [line.strip().lstrip("\ufeff") for line in text.splitlines() if line.strip().lstrip("\ufeff").startswith("{")]
    try:
        info = json.loads(candidates[-1] if candidates else (text or "{}"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Unexpected WinRM output: {output[:200]!r}") from exc
    if not isinstance(info, dict):
        raise ValueError(f"Unexpected WinRM output: {output[:200]!r}")
    return WindowsInventory(product=product_name(info), build=installed_build(info), raw=info)


def collect_windows_inventory(asset: Asset, vault: ZoneVaultClient) -> WindowsInventory:
    """WinRM over HTTPS (5986) with a read-only account; the host certificate is validated."""
    if asset.role not in AUTH_ELIGIBLE_ROLES:
        raise ReadOnlyScopeError(f"Asset role {asset.role} is not eligible for credentialed scanning.")
    from app.config import settings
    creds = vault.get_readonly_credential(zone=ROLE_TO_ZONE[asset.role], protocol="winrm")
    kwargs = {"ca_trust_path": settings.winrm_ca_bundle} if settings.winrm_ca_bundle else {}
    session = winrm.Session(
        f"https://{asset.ip_address}:5986/wsman",
        auth=(creds["username"], creds["password"]),
        transport="ntlm",
        server_cert_validation="validate",
        # pywinrm's own defaults, written out so a hung host can't hold a store's scan
        operation_timeout_sec=20,
        read_timeout_sec=30,
        **kwargs,
    )
    res = session.run_ps(ALLOWED_WINRM_PS)
    if res.status_code != 0:
        raise RuntimeError(f"WinRM inventory failed: {res.std_err.decode('utf-8', errors='ignore')[:300]}")
    inv = parse_windows_inventory(res.std_out.decode("utf-8", errors="ignore"))
    if not inv.product or not inv.build:
        raise ValueError(f"Windows version not recognised: {inv.raw}")
    return inv


# PCI DSS v4.0.1 req. 11.3.1.2: internal scans must be authenticated, and only systems
# that are *unable* to accept credentials may be documented as exceptions.
PCI_CANNOT_ACCEPT = "EXCEPTION: cannot accept credentials"
PCI_OUT_OF_SCOPE = "OUT OF SCOPE: unmanaged device, not part of the CDE"
PCI_POLICY_EXCLUDED = "EXCLUDED BY POLICY: compensating control must be documented"
PCI_GAP = "GAP: accepts credentials but has no authenticated scan"
PCI_PENDING = "UNCLASSIFIED: approve and classify before assessment"


def pci_status(asset: Asset) -> tuple[str, str]:
    """(status, justification) for one asset, or ("", "") if it had a successful authenticated scan."""
    if asset.status == ApprovalStatus.BLOCKED_EXCLUDED:
        return PCI_POLICY_EXCLUDED, asset.auth_exception_reason or "In EXCLUDED_IPS or SENSITIVE_VLANS."
    if asset.status == ApprovalStatus.BYOD_PASSIVE_ONLY or asset.role == AssetRole.BYOD_MOBILE:
        return PCI_OUT_OF_SCOPE, "Randomized-MAC personal device; must not be on a CDE network segment."
    if asset.role == AssetRole.PRINTER:
        return PCI_CANNOT_ACCEPT, ("Network/receipt printer: no authenticated OS interface for package "
                                   "inventory; probing raw print ports crashes spoolers.")
    if asset.role == AssetRole.CAMERA:
        return PCI_CANNOT_ACCEPT, ("Security camera: embedded firmware with no authenticated OS interface "
                                   "for package inventory. Covered by firmware version matching and kept "
                                   "off cardholder-data VLANs (Overwatch flags a camera on the wrong VLAN).")
    if asset.status == ApprovalStatus.PENDING_APPROVAL or asset.role in (None, AssetRole.UNKNOWN):
        return PCI_PENDING, "Not yet classified by an administrator."
    if asset.role in AUTH_ELIGIBLE_ROLES:
        if asset.last_scan_at and asset.os_release and not (asset.last_scan_error or "").count("credentialed"):
            return "", ""
        return PCI_GAP, asset.auth_exception_reason or "Credentialed scan has not succeeded yet."
    # Workstations and anything else that runs a normal OS can accept credentials
    return PCI_GAP, ("Accepts credentials, but this hub has no authenticated scanner for this role yet "
                     "(Windows patch matching isn't implemented). Cover it with an authenticated scanner.")


def csv_safe(value) -> str:
    """Spreadsheet apps run a cell starting with = + - @ (or a tab/CR) as a formula. Device
    data comes off store networks, so quote it."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def generate_pci_exception_log_csv(assets: List[Asset]) -> str:
    """Every asset without a successful authenticated scan, with a status a QSA can check.
    GAP rows are not exceptions: they are work to do before an assessment."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Site ID", "Asset IP", "MAC Address", "Asset Role", "Approval Status",
        "PCI 11.3.1.2 Status", "Justification / Action", "Last Scan (UTC)",
    ])
    for asset in sorted(assets, key=lambda a: (a.site_id, a.ip_address)):
        status, why = pci_status(asset)
        if not status:
            continue
        writer.writerow([csv_safe(v) for v in (
            asset.site_id, asset.ip_address, asset.mac_address,
            asset.role.value if asset.role else "", asset.status.value if asset.status else "",
            status, why, asset.last_scan_at.isoformat() if asset.last_scan_at else "never",
        )])
    return buf.getvalue()
