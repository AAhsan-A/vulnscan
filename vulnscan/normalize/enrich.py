"""Enrichment: KEV membership, CWE and OWASP tagging.

These add context the raw scanners do not provide. KEV membership in
particular is what lets the report sort an actively-exploited vulnerability
ahead of a theoretically higher CVSS one that nobody is exploiting.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

_DATA = Path(__file__).resolve().parent.parent / "data" / "kev_sample.json"


@lru_cache(maxsize=1)
def load_kev(path: str | None = None) -> frozenset[str]:
    p = Path(path) if path else _DATA
    try:
        data = json.loads(p.read_text())
    except (OSError, json.JSONDecodeError):
        return frozenset()
    return frozenset(c.upper() for c in data.get("cves", []))


# Keyword -> (CWE, OWASP 2021 category). Checked against the finding title and
# description. First match wins, so order from specific to general.
_TAG_RULES: list[tuple[tuple[str, ...], str, str]] = [
    (("sql injection", "sqli"), "CWE-89", "A03:2021 Injection"),
    (("command injection", "os command"), "CWE-78", "A03:2021 Injection"),
    (("cross-site scripting", "xss"), "CWE-79", "A03:2021 Injection"),
    (("xml external entity", "xxe"), "CWE-611", "A05:2021 Security Misconfiguration"),
    (("ssrf", "server-side request forgery"), "CWE-918", "A10:2021 SSRF"),
    (("path traversal", "directory traversal", "lfi"), "CWE-22", "A01:2021 Broken Access Control"),
    (("directory listing", "directory indexing"), "CWE-548", "A05:2021 Security Misconfiguration"),
    (("default credential", "default password", "default account"), "CWE-1392", "A07:2021 Identification and Authentication Failures"),
    (("anonymous", "no authentication", "without authentication"), "CWE-306", "A07:2021 Identification and Authentication Failures"),
    (("weak cipher", "rc4", "3des", "export cipher", "null cipher"), "CWE-327", "A02:2021 Cryptographic Failures"),
    (("sslv2", "sslv3", "tls 1.0", "tls 1.1", "poodle", "drown", "beast"), "CWE-327", "A02:2021 Cryptographic Failures"),
    (("self-signed", "expired", "certificate", "hostname mismatch"), "CWE-295", "A02:2021 Cryptographic Failures"),
    (("heartbleed",), "CWE-125", "A06:2021 Vulnerable and Outdated Components"),
    (("outdated", "end of life", "unsupported version", "obsolete"), "CWE-1104", "A06:2021 Vulnerable and Outdated Components"),
    (("missing header", "security header", "x-frame-options", "content-security-policy", "hsts"), "CWE-693", "A05:2021 Security Misconfiguration"),
    (("open port", "service detected", "banner"), "CWE-200", "A05:2021 Security Misconfiguration"),
    (("clickjack",), "CWE-1021", "A05:2021 Security Misconfiguration"),
    (("information disclosure", "info leak", "verbose error"), "CWE-200", "A01:2021 Broken Access Control"),
]


def tag(finding) -> None:
    """Attach CWE/OWASP to a finding in place when not already set."""
    if finding.cwe and finding.owasp:
        return
    haystack = f"{finding.title} {finding.description}".lower()
    for needles, cwe, owasp in _TAG_RULES:
        if any(n in haystack for n in needles):
            finding.cwe = finding.cwe or cwe
            finding.owasp = finding.owasp or owasp
            return


def mark_kev(finding, kev: frozenset[str]) -> None:
    if any(cve in kev for cve in finding.cves):
        finding.kev = True
