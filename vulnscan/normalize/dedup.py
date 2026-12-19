"""Cross-tool deduplication and ordering."""
from __future__ import annotations

from ..models import Finding, Severity


def dedup(findings: list[Finding]) -> list[Finding]:
    """Merge findings that describe the same issue on the same location.

    When two tools report the same thing we keep the richest evidence, the
    union of CVE identifiers and source tools, and the highest severity.
    """
    merged: dict[str, Finding] = {}
    for f in findings:
        key = f.dedup_key
        if key not in merged:
            merged[key] = f
            continue
        existing = merged[key]
        # union of source tools
        tools = sorted(set(
            existing.source_tool.split("+") + f.source_tool.split("+")
        ))
        existing.source_tool = "+".join(tools)
        # richest evidence / description
        if len(f.evidence) > len(existing.evidence):
            existing.evidence = f.evidence
        if len(f.description) > len(existing.description):
            existing.description = f.description
        if not existing.remediation and f.remediation:
            existing.remediation = f.remediation
        # union of CVEs and references
        existing.cves = sorted(set(existing.cves) | set(f.cves))
        existing.references = sorted(set(existing.references) | set(f.references))
        existing.kev = existing.kev or f.kev
        existing.cwe = existing.cwe or f.cwe
        existing.owasp = existing.owasp or f.owasp
        # highest severity and CVSS win
        if f.severity.rank > existing.severity.rank:
            existing.severity = f.severity
        if (f.cvss or 0) > (existing.cvss or 0):
            existing.cvss = f.cvss
    return list(merged.values())


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Highest severity first; KEV ahead of non-KEV at equal severity; then
    by CVSS, then host and port for a stable order."""
    return sorted(
        findings,
        key=lambda f: (
            -f.severity.rank,
            0 if f.kev else 1,
            -(f.cvss or 0),
            f.host,
            f.port or 0,
        ),
    )
