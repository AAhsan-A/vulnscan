"""Core data models shared by every component of vulnscan.

The Finding is the single normalized unit that every scanner runner produces.
Keeping one schema means the dedup, scoring, storage and report layers never
need to know which tool a finding came from.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Ordered severity bands. The numeric rank drives sorting and scoring."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @property
    def weight(self) -> int:
        """Weight used by the aggregate risk score."""
        return _SEVERITY_WEIGHT[self]

    @classmethod
    def coerce(cls, value: Any) -> "Severity":
        if isinstance(value, Severity):
            return value
        if value is None:
            return cls.INFO
        key = str(value).strip().lower()
        aliases = {
            "crit": cls.CRITICAL,
            "critical": cls.CRITICAL,
            "high": cls.HIGH,
            "medium": cls.MEDIUM,
            "moderate": cls.MEDIUM,
            "med": cls.MEDIUM,
            "low": cls.LOW,
            "info": cls.INFO,
            "informational": cls.INFO,
            "information": cls.INFO,
            "none": cls.INFO,
            "unknown": cls.INFO,
            "warn": cls.LOW,
            "warning": cls.LOW,
            "ok": cls.INFO,
        }
        return aliases.get(key, cls.INFO)


_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

_SEVERITY_WEIGHT = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 20,
    Severity.MEDIUM: 8,
    Severity.LOW: 2,
    Severity.INFO: 0,
}


@dataclass
class Finding:
    """One normalized security finding from any tool."""

    host: str
    title: str
    source_tool: str
    port: int | None = None
    protocol: str = "tcp"
    service: str | None = None
    severity: Severity = Severity.INFO
    description: str = ""
    evidence: str = ""
    remediation: str = ""
    cves: list[str] = field(default_factory=list)
    cvss: float | None = None
    cwe: str | None = None
    owasp: str | None = None
    kev: bool = False
    references: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.severity = Severity.coerce(self.severity)
        # Normalize CVE identifiers to the canonical upper-case form.
        self.cves = sorted({c.strip().upper() for c in self.cves if c and c.strip()})

    @property
    def location(self) -> str:
        if self.port:
            return f"{self.host}:{self.port}/{self.protocol}"
        return self.host

    @property
    def dedup_key(self) -> str:
        """Key used to merge the same issue reported by several tools.

        Deliberately excludes the source tool and evidence so that, for
        example, an expired certificate flagged by both sslscan and testssl.sh
        collapses into a single finding.
        """
        norm_title = re.sub(r"\s+", " ", self.title.strip().lower())
        norm_title = re.sub(r"[0-9a-f]{2}(:[0-9a-f]{2})+", "", norm_title)
        return f"{self.host}|{self.port}|{self.protocol}|{norm_title}"

    @property
    def finding_id(self) -> str:
        """Stable id used by storage and diffing across scans over time."""
        return hashlib.sha1(self.dedup_key.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["finding_id"] = self.finding_id
        d["location"] = self.location
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        allowed = {
            "host", "title", "source_tool", "port", "protocol", "service",
            "severity", "description", "evidence", "remediation", "cves",
            "cvss", "cwe", "owasp", "kev", "references",
        }
        return cls(**{k: v for k, v in d.items() if k in allowed})


@dataclass
class ToolRun:
    """Record of whether a given scanner actually executed."""

    name: str
    category: str
    available: bool
    ran: bool
    skipped_reason: str = ""
    duration_s: float = 0.0
    finding_count: int = 0
    command: str = ""


@dataclass
class ScanReport:
    """Everything the report generator and storage layer need."""

    target: str
    title: str
    started: str
    finished: str
    assessor: str = ""
    organization: str = ""
    findings: list[Finding] = field(default_factory=list)
    tool_runs: list[ToolRun] = field(default_factory=list)
    scope: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        c = {s.value: 0 for s in Severity}
        for f in self.findings:
            c[f.severity.value] += 1
        return c

    def risk_score(self) -> int:
        """Aggregate 0-100 risk score from weighted severity counts.

        Saturating so a handful of criticals pins the score near the top
        without a single finding type dominating indefinitely.
        """
        raw = sum(f.severity.weight for f in self.findings)
        if raw <= 0:
            return 0
        # Diminishing returns curve: 1 critical ~ 40, several ~ 90s.
        score = 100 * (1 - 0.5 ** (raw / 45))
        return max(1, min(100, round(score)))

    def risk_grade(self) -> str:
        s = self.risk_score()
        if s >= 80:
            return "F"
        if s >= 60:
            return "D"
        if s >= 40:
            return "C"
        if s >= 20:
            return "B"
        if s >= 1:
            return "A"
        return "A+"

    def hosts(self) -> list[str]:
        return sorted({f.host for f in self.findings})
