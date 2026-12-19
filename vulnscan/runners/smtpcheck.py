"""Built-in SMTP checker, pure Python (socket + smtplib).

Captures the mail server banner (feeds the CVE engine) and checks whether
STARTTLS is offered, so mail submitted in cleartext can be flagged. Runs only
when a mail port is open.
"""
from __future__ import annotations

import socket

from ..models import Finding, Severity
from .base import Runner, RunContext, RunOutcome, register

_SMTP_PORTS = (25, 587, 465)


def _probe(host: str, port: int, timeout: float) -> tuple[str, str]:
    """Return (banner, ehlo_response) or ('','') on failure."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            banner = s.recv(512).decode("latin-1", "replace").strip()
            s.sendall(b"EHLO vulnscan.local\r\n")
            ehlo = s.recv(1024).decode("latin-1", "replace")
            s.sendall(b"QUIT\r\n")
            return banner, ehlo
    except OSError:
        return "", ""


@register
class SmtpCheckRunner(Runner):
    name = "smtpcheck"
    category = "network"
    binary = None
    handles_urls = True
    handles_hosts = True

    def is_available(self) -> tuple[bool, str]:
        return True, ""

    def run(self, ctx: RunContext) -> RunOutcome:
        host = ctx.host
        timeout = float(ctx.extra.get("connect_timeout", 4.0))
        findings: list[Finding] = []
        checked = []
        for port in _SMTP_PORTS:
            banner, ehlo = _probe(host, port, timeout)
            if not banner:
                continue
            checked.append(port)
            findings.append(Finding(
                host=host, port=port, protocol="tcp", service="smtp",
                title="SMTP service banner", source_tool="smtpcheck",
                severity=Severity.INFO,
                description="The SMTP service exposes a version banner.",
                evidence=banner[:200],
                remediation="Suppress detailed version banners where possible.",
            ))
            # STARTTLS only matters on the plaintext submission/relay ports
            if port in (25, 587) and "starttls" not in ehlo.lower():
                findings.append(Finding(
                    host=host, port=port, protocol="tcp", service="smtp",
                    title="SMTP does not offer STARTTLS", source_tool="smtpcheck",
                    severity=Severity.MEDIUM,
                    description="The mail server does not advertise STARTTLS, so mail can be submitted or relayed in cleartext.",
                    evidence=f"EHLO response on {host}:{port} did not include STARTTLS",
                    remediation="Enable STARTTLS on the mail service and require TLS for submission.",
                ))
        if not checked:
            return RunOutcome([], "built-in SMTP check", "no SMTP service found")
        return RunOutcome(findings, f"built-in SMTP check (ports {checked})")
