"""Step 5: real dpkg/rpm ordering and CPE 2.2 -> 2.3 handling."""
import pytest

from app.vuln_engine.cpe import normalize_cpe, parse_cpe
from app.vuln_engine.versions import dpkg_compare, generic_compare, rpm_compare


@pytest.mark.parametrize("a,b,expected", [
    ("1.2~rc1", "1.2", -1),                        # ~ sorts before release (original code got this wrong)
    ("1:2.0", "3.0", 1),                           # epoch wins
    ("3.0.2-0ubuntu1.12", "3.0.2-0ubuntu1.18", -1),
    ("3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.9", 1),
    ("1.0", "1.0-0", 0),
    ("1.0a", "1.0+", -1),                          # letters sort before non-letters
    ("2.8.0~cvs20161113-1+deb9u2", "2.8.0~cvs20161113-1+deb9u1", 1),
])
def test_dpkg_compare(a, b, expected):
    assert dpkg_compare(a, b) == expected


@pytest.mark.parametrize("a,b,expected", [
    ("2:3.1.6-7.el3", "3.1.6-7.el3", 1),
    ("1.0~rc1-1", "1.0-1", -1),
    ("1.0^git1", "1.0", 1),
    ("1.0^git1", "1.0.1", -1),
    ("1.10", "1.9", 1),
    ("1.0-1.el9", "1.0", 0),
])
def test_rpm_compare(a, b, expected):
    assert rpm_compare(a, b) == expected


def test_generic_handles_openssh_style_versions():
    assert generic_compare("8.9p1", "8.10") == -1
    assert generic_compare("8.9p1", "8.9") == 1


def test_nmap_cpe22_normalizes_to_23():
    assert normalize_cpe("cpe:/a:openbsd:openssh:8.9p1") == "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"
    assert parse_cpe("cpe:2.3:o:cisco:ios_xe:17.9.1:*:*:*:*:*:*:*").product_key == "cisco:ios_xe"
    assert parse_cpe("not-a-cpe") is None
