"""Version-to-CVE signature matching.

Takes the banners and service strings that the scanners collected and, when a
detected product version matches a known-vulnerable range, emits a dedicated
CVE finding. This is what turns service discovery into vulnerability detection,
the defining behaviour of a vulnerability scanner. The feed in data/signatures
is a starter set and is meant to be extended like a plugin library.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from ..models import Finding, Severity

_DATA = Path(__file__).resolve().parent.parent / "data" / "signatures.json"


@lru_cache(maxsize=1)
def load_signatures(path: str | None = None) -> list[dict]:
    p = Path(path) if path else _DATA
    try:
        return json.loads(p.read_text()).get("signatures", [])
    except (OSError, json.JSONDecodeError):
        return []


def _parse_version(v: str) -> tuple[int, ...]:
    """Parse a version into comparable integers, including a trailing letter
    component so that, for example, OpenSSL 1.0.1f and 1.0.1g compare correctly."""
    nums = [int(x) for x in re.findall(r"\d+", v)]
    letter_match = re.search(r"[0-9]([a-z])", v)
    letter = (ord(letter_match.group(1)) - 96) if letter_match else 0
    return tuple(nums) + (letter,) if nums else (0, 0)


def _cmp(a: str, b: str) -> int:
    ta, tb = _parse_version(a), _parse_version(b)
    n = max(len(ta), len(tb))
    ta += (0,) * (n - len(ta))
    tb += (0,) * (n - len(tb))
    return (ta > tb) - (ta < tb)


def _version_matches(found: str, cond: dict) -> bool:
    if "lt" in cond:
        return _cmp(found, cond["lt"]) < 0
    if "le" in cond:
        return _cmp(found, cond["le"]) <= 0
    if "eq" in cond:
        # prefix equality on the given number of components
        want = _parse_version(cond["eq"])
        got = _parse_version(found)[:len(want)]
        got += (0,) * (len(want) - len(got))
        return got == want
    if "range" in cond:
        r = cond["range"]
        ok = True
        if "ge" in r:
            ok = ok and _cmp(found, r["ge"]) >= 0
        if "gt" in r:
            ok = ok and _cmp(found, r["gt"]) > 0
        if "le" in r:
            ok = ok and _cmp(found, r["le"]) <= 0
        if "lt" in r:
            ok = ok and _cmp(found, r["lt"]) < 0
        return ok
    return False


def _extract_version(text: str, product: str) -> str | None:
    # product immediately followed by a version, e.g. "apache/2.4.49", "openssh_8.9p1"
    m = re.search(product + r"[^0-9]{0,4}(\d+(?:\.\d+){1,3})", text)
    if m:
        return m.group(1)
    return None


def match_findings(findings: list[Finding], signatures: list[dict] | None = None) -> list[Finding]:
    """Return new CVE findings derived from version banners in `findings`."""
    sigs = signatures if signatures is not None else load_signatures()
    out: list[Finding] = []
    seen: set[tuple] = set()
    for f in findings:
        text = f"{f.service or ''} {f.evidence} {f.title} {f.description}".lower()
        for sig in sigs:
            product = sig["product"].lower()
            if product not in text:
                continue
            version = _extract_version(text, product)
            if version is None or not _version_matches(version, sig.get("version", {})):
                continue
            key = (f.host, f.port, sig["id"])
            if key in seen:
                continue
            seen.add(key)
            out.append(Finding(
                host=f.host, port=f.port, protocol=f.protocol, service=f.service,
                title=sig["title"],
                source_tool="vulndb",
                severity=Severity.coerce(sig.get("severity", "medium")),
                description=sig.get("description", ""),
                evidence=f"Detected {product} {version} on {f.location} matches {', '.join(sig['cves'])}",
                cves=sig.get("cves", []),
                cvss=sig.get("cvss"),
                references=sig.get("references", []),
                remediation=sig.get("remediation", "Upgrade the affected software to a fixed version."),
            ))
    return out
