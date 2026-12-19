"""nikto runner: web server misconfigurations and known issues.

nikto's structured writers (xml/csv/json) are unreliable across builds (DTD
errors, malformed CSV). Its plain-text stdout, by contrast, is stable, so the
runner parses that and filters out the status/banner lines.
"""
from __future__ import annotations

import subprocess
from urllib.parse import urlparse

from ..models import Finding, Severity
from .base import Runner, RunContext, RunOutcome, register

# stdout lines beginning with these (after the "+ " marker) are status noise.
_SKIP_PREFIXES = (
    "Target IP", "Target Hostname", "Target Port", "SSL Info", "Start Time",
    "End Time", "Server:", "No CGI", "Root page", "items checked",
    "host(s) tested", "ERROR", "Nikto", "Scan terminated", "0 host",
    "Cookie", "Allowed HTTP Methods",
)


def parse_nikto_text(text: str, host: str, port: int) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith("+ "):
            continue
        body = line[2:].strip()
        if not body or any(body.startswith(p) for p in _SKIP_PREFIXES):
            continue
        if body in seen:
            continue
        seen.add(body)
        findings.append(Finding(
            host=host, port=port, protocol="tcp", service="http",
            title=_summarize(body),
            source_tool="nikto",
            severity=Severity.LOW,   # refined by the scoring rubric
            description=body,
            evidence=body,
            remediation="Review the reported item and harden the web server configuration.",
        ))
    return findings


def _summarize(desc: str) -> str:
    first = desc.split(".")[0].strip()
    return (first[:110] + "...") if len(first) > 110 else (first or desc[:110])


@register
class NiktoRunner(Runner):
    name = "nikto"
    category = "web"
    binary = "nikto"
    handles_urls = True
    handles_hosts = False   # needs a web endpoint

    def run(self, ctx: RunContext) -> RunOutcome:
        if ctx.is_url:
            parsed = urlparse(ctx.target)
            host = parsed.hostname or ctx.host
            is_https = parsed.scheme == "https"
            port = parsed.port or (443 if is_https else 80)
        else:  # not normally reached (handles_hosts False), kept for safety
            host, port, is_https = ctx.host, 80, False

        maxtime = min(ctx.timeout_s, 240)
        argv = ["nikto", "-h", host, "-p", str(port),
                "-Tuning", "123bde", "-maxtime", str(maxtime), "-nointeractive"]
        if is_https or port == 443:
            argv.append("-ssl")
        cmd = " ".join(argv)
        try:
            proc = self._exec(argv, ctx.timeout_s)
        except subprocess.TimeoutExpired:
            return RunOutcome([], cmd, "nikto timed out")
        out = proc.stdout + "\n" + proc.stderr
        findings = parse_nikto_text(out, ctx.host, port)
        if not findings and "item(s) reported" not in out and "+ " not in out:
            return RunOutcome([], cmd, "nikto produced no output (host unreachable?)")
        return RunOutcome(findings, cmd)
