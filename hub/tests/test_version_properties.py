"""Version comparators checked against the real tools, not against our own expectations.

dpkg: hypothesis builds Debian-shaped versions (epochs, tildes, +dfsg, ubuntu
backports) & every pair is checked against `dpkg --compare-versions`.
rpm: no rpm binary in CI, so the cases come from rpm's own test suite
(tests/rpmvercmp.at) plus ordering laws on generated versions.
"""
import shutil
import subprocess
from functools import cmp_to_key

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from app.vuln_engine.versions import _rpmvercmp, dpkg_compare, rpm_compare

DPKG = shutil.which("dpkg")

upstream_piece = st.one_of(
    st.integers(0, 40).map(str),
    st.sampled_from(["~rc1", "~beta2", "~", "+dfsg", "+git20260101", "a", "p1", ".0", "+really1.2", "-"]),
)
upstream = st.lists(upstream_piece, min_size=1, max_size=5).map(lambda parts: "".join(parts)).map(
    lambda s: s.lstrip("~+.-") or "1").map(lambda s: s if s[0].isdigit() else "1" + s)
revision = st.one_of(st.none(), st.sampled_from([
    "1", "0ubuntu1", "0ubuntu1.12", "0ubuntu1.18", "1ubuntu0.1~esm1", "2+deb12u1", "1build1", "3~bpo12+1"]))
epoch = st.one_of(st.none(), st.integers(0, 3))


@st.composite
def deb_versions(draw):
    up = draw(upstream)
    rev = draw(revision)
    if rev is None:
        up = up.replace("-", ".")     # a hyphen in upstream needs a revision
    ep = draw(epoch)
    return (f"{ep}:" if ep is not None else "") + up + (f"-{rev}" if rev else "")


def _dpkg_says(a: str, b: str) -> int:
    for op, val in (("lt", -1), ("eq", 0), ("gt", 1)):
        if subprocess.run([DPKG, "--compare-versions", a, op, b]).returncode == 0:
            return val
    raise AssertionError(f"dpkg rejected {a!r} or {b!r}")


@pytest.mark.skipif(DPKG is None, reason="needs dpkg")
@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(deb_versions(), deb_versions())
def test_dpkg_compare_agrees_with_real_dpkg(a, b):
    assert dpkg_compare(a, b) == _dpkg_says(a, b), (a, b)


@pytest.mark.skipif(DPKG is None, reason="needs dpkg")
@pytest.mark.parametrize("a,b", [
    ("3.0.2-0ubuntu1.12", "3.0.2-0ubuntu1.18"),     # the backport the original engine got wrong
    ("1:2.0", "3.0"), ("1.0~rc1", "1.0"), ("1.0", "1.0+dfsg"), ("2.36-0ubuntu1", "2.36-0ubuntu1~esm1"),
    ("7.81.0-1ubuntu1.20", "7.81.0-1ubuntu1.3"), ("1.2.3-1", "1.2.3"), ("0:1.0", "1.0"),
])
def test_dpkg_compare_known_tricky_pairs(a, b):
    assert dpkg_compare(a, b) == _dpkg_says(a, b)


# Every RPMVERCMP(a, b, expected) line of rpm's tests/rpmvercmp.at
# (github.com/rpm-software-management/rpm, master, fetched 15 Dec 2026)
RPMVERCMP_CASES = [
    ('1.0', '1.0', 0),
    ('1.0', '2.0', -1),
    ('2.0', '1.0', 1),
    ('2.0.1', '2.0.1', 0),
    ('2.0', '2.0.1', -1),
    ('2.0.1', '2.0', 1),
    ('2.0.1a', '2.0.1a', 0),
    ('2.0.1a', '2.0.1', 1),
    ('2.0.1', '2.0.1a', -1),
    ('5.5p1', '5.5p1', 0),
    ('5.5p1', '5.5p2', -1),
    ('5.5p2', '5.5p1', 1),
    ('5.5p10', '5.5p10', 0),
    ('5.5p1', '5.5p10', -1),
    ('5.5p10', '5.5p1', 1),
    ('10xyz', '10.1xyz', -1),
    ('10.1xyz', '10xyz', 1),
    ('xyz10', 'xyz10', 0),
    ('xyz10', 'xyz10.1', -1),
    ('xyz10.1', 'xyz10', 1),
    ('xyz.4', 'xyz.4', 0),
    ('xyz.4', '8', -1),
    ('8', 'xyz.4', 1),
    ('xyz.4', '2', -1),
    ('2', 'xyz.4', 1),
    ('5.5p2', '5.6p1', -1),
    ('5.6p1', '5.5p2', 1),
    ('5.6p1', '6.5p1', -1),
    ('6.5p1', '5.6p1', 1),
    ('6.0.rc1', '6.0', 1),
    ('6.0', '6.0.rc1', -1),
    ('10b2', '10a1', 1),
    ('10a2', '10b2', -1),
    ('1.0aa', '1.0aa', 0),
    ('1.0a', '1.0aa', -1),
    ('1.0aa', '1.0a', 1),
    ('10.0001', '10.0001', 0),
    ('10.0001', '10.1', 0),
    ('10.1', '10.0001', 0),
    ('10.0001', '10.0039', -1),
    ('10.0039', '10.0001', 1),
    ('4.999.9', '5.0', -1),
    ('5.0', '4.999.9', 1),
    ('20101121', '20101121', 0),
    ('20101121', '20101122', -1),
    ('20101122', '20101121', 1),
    ('2_0', '2_0', 0),
    ('2.0', '2_0', 0),
    ('2_0', '2.0', 0),
    ('a', 'a', 0),
    ('a+', 'a+', 0),
    ('a+', 'a_', 0),
    ('a_', 'a+', 0),
    ('+a', '+a', 0),
    ('+a', '_a', 0),
    ('_a', '+a', 0),
    ('+_', '+_', 0),
    ('_+', '+_', 0),
    ('_+', '_+', 0),
    ('+', '_', 0),
    ('_', '+', 0),
    ('1.0~rc1', '1.0~rc1', 0),
    ('1.0~rc1', '1.0', -1),
    ('1.0', '1.0~rc1', 1),
    ('1.0~rc1', '1.0~rc2', -1),
    ('1.0~rc2', '1.0~rc1', 1),
    ('1.0~rc1~git123', '1.0~rc1~git123', 0),
    ('1.0~rc1~git123', '1.0~rc1', -1),
    ('1.0~rc1', '1.0~rc1~git123', 1),
    ('1.0^', '1.0^', 0),
    ('1.0^', '1.0', 1),
    ('1.0', '1.0^', -1),
    ('1.0^git1', '1.0^git1', 0),
    ('1.0^git1', '1.0', 1),
    ('1.0', '1.0^git1', -1),
    ('1.0^git1', '1.0^git2', -1),
    ('1.0^git2', '1.0^git1', 1),
    ('1.0^git1', '1.01', -1),
    ('1.01', '1.0^git1', 1),
    ('1.0^20160101', '1.0^20160101', 0),
    ('1.0^20160101', '1.0.1', -1),
    ('1.0.1', '1.0^20160101', 1),
    ('1.0^20160101^git1', '1.0^20160101^git1', 0),
    ('1.0^20160102', '1.0^20160101^git1', 1),
    ('1.0^20160101^git1', '1.0^20160102', -1),
    ('1.0~rc1^git1', '1.0~rc1^git1', 0),
    ('1.0~rc1^git1', '1.0~rc1', 1),
    ('1.0~rc1', '1.0~rc1^git1', -1),
    ('1.0^git1~pre', '1.0^git1~pre', 0),
    ('1.0^git1', '1.0^git1~pre', 1),
    ('1.0^git1~pre', '1.0^git1', -1),
]


@pytest.mark.parametrize("a,b,expected", RPMVERCMP_CASES)
def test_rpmvercmp_matches_rpms_own_test_suite(a, b, expected):
    assert _rpmvercmp(a, b) == expected


rpm_versions = st.from_regex(r"\A[0-9]{1,3}(\.[0-9a-z]{1,3}){0,3}(~rc[0-9])?(\^git[0-9])?-[0-9]{1,2}(\.el[89])?\Z")


@settings(max_examples=300, deadline=None)
@given(st.lists(rpm_versions, min_size=3, max_size=8))
def test_rpm_compare_is_a_total_order(vs):
    for a in vs:
        assert rpm_compare(a, a) == 0
        for b in vs:
            assert rpm_compare(a, b) == -rpm_compare(b, a)
    ordered = sorted(vs, key=cmp_to_key(rpm_compare))
    for x, y in zip(ordered, ordered[1:]):
        assert rpm_compare(x, y) <= 0
