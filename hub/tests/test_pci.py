"""Step 9: PCI DSS 11.3.1.2 log separates real exceptions from gaps."""
from datetime import datetime, timezone

from app.database import ApprovalStatus, Asset, AssetRole
from app.scanner.auth_readonly import (
    PCI_CANNOT_ACCEPT, PCI_GAP, PCI_OUT_OF_SCOPE, PCI_POLICY_EXCLUDED, generate_pci_exception_log_csv, pci_status,
)


def _a(role, status=ApprovalStatus.APPROVED, **kw):
    return Asset(site_id="STORE-001", ip_address="10.0.0.1", mac_address="00:11:22:33:44:55",
                 role=role, status=status, **kw)


def test_workstation_is_a_gap_not_an_exception():
    """The original logged workstations as 'Non-critical endpoint' exceptions."""
    status, _ = pci_status(_a(AssetRole.WORKSTATION))
    assert status == PCI_GAP


def test_printer_is_a_real_exception():
    assert pci_status(_a(AssetRole.PRINTER, ApprovalStatus.PASSIVE_ONLY))[0] == PCI_CANNOT_ACCEPT


def test_byod_and_excluded():
    assert pci_status(_a(AssetRole.BYOD_MOBILE, ApprovalStatus.BYOD_PASSIVE_ONLY))[0] == PCI_OUT_OF_SCOPE
    assert pci_status(_a(AssetRole.UNKNOWN, ApprovalStatus.BLOCKED_EXCLUDED))[0] == PCI_POLICY_EXCLUDED


def test_server_needs_successful_credentialed_scan():
    never = _a(AssetRole.POS_BOH)
    assert pci_status(never)[0] == PCI_GAP
    ok = _a(AssetRole.POS_BOH, os_release="ubuntu-22.04", last_scan_at=datetime.now(timezone.utc))
    assert pci_status(ok) == ("", "")
    failed = _a(AssetRole.POS_BOH, os_release="ubuntu-22.04", last_scan_at=datetime.now(timezone.utc),
                last_scan_error="credentialed: auth failed")
    assert pci_status(failed)[0] == PCI_GAP


def test_csv_omits_compliant_assets():
    ok = _a(AssetRole.STORE_ROUTER, os_release="debian-12", last_scan_at=datetime.now(timezone.utc))
    csv_text = generate_pci_exception_log_csv([ok, _a(AssetRole.WORKSTATION)])
    assert csv_text.count("\n") == 2       # header + the workstation only
