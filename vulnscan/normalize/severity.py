"""Severity scoring.

Order of precedence, strongest first:
  1. CISA KEV membership  -> at least HIGH, CRITICAL if CVSS is also high.
  2. A tool-supplied severity (nuclei, testssl) that is already specific.
  3. CVSS base score banding.
  4. A heuristic rubric keyed on the finding text, for issues with no CVE.
"""
from __future__ import annotations

import re

from ..models import Finding, Severity
from . import enrich


def cvss_to_band(score: float | None) -> Severity | None:
    if score is None:
        return None
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


# (keywords, severity). Applied only when no CVE/CVSS and the tool did not
# already give a specific severity. Specific patterns first.
_RUBRIC: list[tuple[tuple[str, ...], Severity]] = [
    (("sql injection", "command injection", "remote code", "rce", "deserializ"), Severity.CRITICAL),
    (("default credential", "default password", "anonymous ftp", "no authentication"), Severity.HIGH),
    (("sslv2", "sslv3", "heartbleed", "poodle", "drown", "shellshock"), Severity.HIGH),
    (("directory traversal", "path traversal", "lfi", "xxe", "ssrf"), Severity.HIGH),
    (("cross-site scripting", "xss", "weak cipher", "rc4", "3des", "tls 1.0", "tls 1.1"), Severity.MEDIUM),
    (("self-signed", "expired certificate", "hostname mismatch", "directory listing"), Severity.MEDIUM),
    (("missing header", "security header", "clickjack", "hsts", "verbose error", "outdated"), Severity.LOW),
    (("open port", "service detected", "banner", "fingerprint"), Severity.INFO),
]


def _matches(needle: str, haystack: str) -> bool:
    # whole-word match so short tokens like "rce" do not match inside "force"
    return re.search(r"\b" + re.escape(needle) + r"\b", haystack) is not None


def _heuristic(finding: Finding) -> Severity:
    haystack = f"{finding.title} {finding.description}".lower()
    for needles, sev in _RUBRIC:
        if any(_matches(n, haystack) for n in needles):
            return sev
    return finding.severity  # keep whatever the tool said (default info)


def score_findings(findings: list[Finding], kev: frozenset[str] | None = None) -> None:
    """Assign final severity, KEV flag and CWE/OWASP tags in place."""
    if kev is None:
        kev = enrich.load_kev()

    for f in findings:
        enrich.mark_kev(f, kev)
        enrich.tag(f)

        band = cvss_to_band(f.cvss)
        if band is not None:
            f.severity = band
        elif f.severity in (Severity.INFO, Severity.LOW):
            # tool gave nothing specific; fall back to the rubric
            f.severity = _heuristic(f)

        # KEV override: actively exploited issues are never ranked below HIGH.
        if f.kev:
            if f.severity.rank < Severity.HIGH.rank:
                f.severity = Severity.HIGH
            if (f.cvss or 0) >= 9.0:
                f.severity = Severity.CRITICAL
