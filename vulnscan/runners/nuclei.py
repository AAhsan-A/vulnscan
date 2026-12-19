"""nuclei runner: template-based detection with native severity and CVEs.

nuclei needs its community templates, which are fetched over the network on
first run. The runner detects whether templates are present and, if not,
reports that as the skip reason rather than running a template-less scan.
"""
from __future__ import annotations

import json
import os
import subprocess

from ..models import Finding, Severity
from .base import Runner, RunContext, RunOutcome, register


def parse_nuclei_jsonl(text: str, fallback_host: str) -> list[Finding]:
    findings: list[Finding] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = rec.get("info", {})
        classification = info.get("classification", {}) or {}
        cves = [c.upper() for c in (classification.get("cve-id") or []) if c]
        cvss = classification.get("cvss-score")
        host = rec.get("host", fallback_host)
        matched = rec.get("matched-at", host)
        findings.append(Finding(
            host=fallback_host,
            port=rec.get("port"),
            protocol="tcp",
            service=rec.get("type", "http"),
            title=info.get("name", rec.get("template-id", "nuclei finding")),
            source_tool="nuclei",
            severity=Severity.coerce(info.get("severity", "info")),
            description=info.get("description", "") or info.get("name", ""),
            evidence=f"{matched}",
            cves=cves,
            cvss=float(cvss) if cvss else None,
            references=info.get("reference", []) or [],
            remediation=info.get("remediation", "") or "Apply the vendor patch or mitigation for the matched template.",
        ))
    return findings


@register
class NucleiRunner(Runner):
    name = "nuclei"
    category = "web"
    binary = "nuclei"
    handles_urls = True
    handles_hosts = True

    def is_available(self) -> tuple[bool, str]:
        if not self.binary_path():
            return False, "binary 'nuclei' not found on PATH"
        tmpl = os.path.expanduser("~/nuclei-templates")
        tmpl2 = os.path.expanduser("~/.local/nuclei-templates")
        if not (os.path.isdir(tmpl) or os.path.isdir(tmpl2)):
            return False, "nuclei is installed but templates are not present (run 'nuclei -update-templates')"
        return True, ""

    def run(self, ctx: RunContext) -> RunOutcome:
        argv = ["nuclei", "-u", ctx.target, "-jsonl", "-silent",
                "-no-color", "-timeout", "10"]
        cmd = " ".join(argv)
        try:
            proc = self._exec(argv, ctx.timeout_s)
        except subprocess.TimeoutExpired:
            return RunOutcome([], cmd, "nuclei timed out")
        return RunOutcome(parse_nuclei_jsonl(proc.stdout, ctx.host), cmd)
