"""Deterministic version comparison for distro packages.

dpkg_compare follows Debian Policy 5.6.12 (epoch, upstream, revision; `~` sorts
before everything, letters before non-letters). rpm_compare follows rpm's
rpmvercmp (epoch, then version, then release; `~` sorts before, `^` after).
Both return -1, 0 or 1 like the classic cmp().
"""
import re


def _cmp(a, b) -> int:
    return (a > b) - (a < b)


# --- dpkg -------------------------------------------------------------------

def _split_deb(v: str) -> tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    if "-" in v:
        upstream, revision = v.rsplit("-", 1)
    else:
        upstream, revision = v, "0"
    return epoch, upstream, revision


def _deb_char_order(c: str) -> int:
    if c == "~":
        return -1
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _deb_part_cmp(a: str, b: str) -> int:
    ia = ib = 0
    while ia < len(a) or ib < len(b):
        # Non-digit prefix, compared char by char with Debian's ordering
        while (ia < len(a) and not a[ia].isdigit()) or (ib < len(b) and not b[ib].isdigit()):
            ca = _deb_char_order(a[ia]) if ia < len(a) and not a[ia].isdigit() else 0
            cb = _deb_char_order(b[ib]) if ib < len(b) and not b[ib].isdigit() else 0
            if ca != cb:
                return _cmp(ca, cb)
            ia += 1
            ib += 1
        # Numeric run
        na = nb = ""
        while ia < len(a) and a[ia].isdigit():
            na += a[ia]
            ia += 1
        while ib < len(b) and b[ib].isdigit():
            nb += b[ib]
            ib += 1
        diff = _cmp(int(na or 0), int(nb or 0))
        if diff:
            return diff
    return 0


def dpkg_compare(a: str, b: str) -> int:
    ea, ua, ra = _split_deb(a)
    eb, ub, rb = _split_deb(b)
    return _cmp(ea, eb) or _deb_part_cmp(ua, ub) or _deb_part_cmp(ra, rb)


# --- rpm --------------------------------------------------------------------

_RPM_SEG = re.compile(r"(\d+|[a-zA-Z]+|~|\^)")


def _rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    sa, sb = _RPM_SEG.findall(a), _RPM_SEG.findall(b)
    i = 0
    while i < len(sa) or i < len(sb):
        xa = sa[i] if i < len(sa) else None
        xb = sb[i] if i < len(sb) else None
        # Tilde sorts before anything, even the end of the string
        if xa == "~" or xb == "~":
            if xa != xb:
                return -1 if xa == "~" else 1
            i += 1
            continue
        # Caret sorts after the end of the string but before any other segment
        if xa == "^" or xb == "^":
            if xa is None:
                return -1
            if xb is None:
                return 1
            if xa != xb:
                return -1 if xa == "^" else 1
            i += 1
            continue
        if xa is None or xb is None:
            return -1 if xa is None else 1
        if xa.isdigit() and xb.isdigit():
            d = _cmp(int(xa), int(xb))
        elif xa.isdigit() != xb.isdigit():
            # Numeric segments are newer than alphabetic ones
            d = 1 if xa.isdigit() else -1
        else:
            d = _cmp(xa, xb)
        if d:
            return d
        i += 1
    return 0


def _split_rpm(v: str) -> tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    version, _, release = v.partition("-")
    return epoch, version, release


def rpm_compare(a: str, b: str) -> int:
    ea, va, ra = _split_rpm(a)
    eb, vb, rb = _split_rpm(b)
    d = _cmp(ea, eb) or _rpmvercmp(va, vb)
    if d:
        return d
    # A missing release on either side matches any release
    if not ra or not rb:
        return 0
    return _rpmvercmp(ra, rb)


# --- generic (upstream / CPE versions) --------------------------------------

def generic_compare(a: str, b: str) -> int:
    """For upstream versions like 8.9p1 or 3.0.15 that PEP 440 can't parse.
    Uses rpmvercmp's segment rules, which order 8.9 < 8.9p1 < 8.10 correctly."""
    return _rpmvercmp(a.strip(), b.strip())


def compare(scheme: str, a: str, b: str) -> int:
    if scheme == "deb":
        return dpkg_compare(a, b)
    if scheme == "rpm":
        return rpm_compare(a, b)
    return generic_compare(a, b)
