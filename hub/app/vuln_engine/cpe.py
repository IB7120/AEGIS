"""CPE helpers. Nmap reports CPE 2.2 URIs (cpe:/a:openbsd:openssh:8.9p1);
NVD and our advisories use CPE 2.3 formatted strings (cpe:2.3:a:openbsd:openssh:8.9p1:*:...)."""
from dataclasses import dataclass
from typing import Optional

_WILD = {"", "*", "-"}


@dataclass(frozen=True)
class Cpe:
    part: str
    vendor: str
    product: str
    version: str

    @property
    def product_key(self) -> str:
        return f"{self.vendor}:{self.product}"

    def to_23(self) -> str:
        fields = [self.part, self.vendor, self.product, self.version or "*"] + ["*"] * 7
        return "cpe:2.3:" + ":".join(fields)


def parse_cpe(value: str) -> Optional[Cpe]:
    """Accepts either CPE 2.2 URI or 2.3 formatted string. Returns None if unusable."""
    v = value.strip().lower()
    if v.startswith("cpe:2.3:"):
        parts = v[len("cpe:2.3:"):].split(":")
    elif v.startswith("cpe:/"):
        parts = v[len("cpe:/"):].split(":")
    else:
        return None
    parts += [""] * (4 - len(parts))
    part, vendor, product, version = parts[:4]
    if part not in {"a", "o", "h"} or not vendor or not product:
        return None
    return Cpe(part, vendor, product, "" if version in _WILD else version)


def normalize_cpe(value: str) -> Optional[str]:
    cpe = parse_cpe(value)
    return cpe.to_23() if cpe else None
