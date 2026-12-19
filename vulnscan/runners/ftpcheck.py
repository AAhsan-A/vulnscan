"""Built-in FTP checker, pure Python (ftplib).

Grabs the FTP banner (which feeds the CVE signature engine) and tests whether
anonymous login is permitted. Runs only when an FTP port is open.
"""
from __future__ import annotations

import ftplib
import socket

from ..models import Finding, Severity
from .base import Runner, RunContext, RunOutcome, register

_FTP_PORTS = (21, 2121, 990)


def _port_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


@register
class FtpCheckRunner(Runner):
    name = "ftpcheck"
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
        for port in _FTP_PORTS:
            if not _port_open(host, port, timeout):
                continue
            checked.append(port)
            ftp = ftplib.FTP()
            banner = ""
            try:
                banner = ftp.connect(host, port, timeout=timeout) or ""
            except ftplib.all_errors:
                continue
            if banner:
                findings.append(Finding(
                    host=host, port=port, protocol="tcp", service="ftp",
                    title="FTP service banner", source_tool="ftpcheck",
                    severity=Severity.INFO,
                    description="The FTP service exposes a version banner.",
                    evidence=banner.strip()[:200],
                    remediation="Suppress detailed version banners where possible.",
                ))
            # anonymous login
            try:
                ftp.login("anonymous", "anonymous@example.com")
                findings.append(Finding(
                    host=host, port=port, protocol="tcp", service="ftp",
                    title="Anonymous FTP login allowed", source_tool="ftpcheck",
                    severity=Severity.HIGH,
                    description="The FTP server accepts anonymous authentication, exposing its contents to unauthenticated users.",
                    evidence=f"anonymous login succeeded on {host}:{port}",
                    remediation="Disable anonymous FTP access, or replace FTP with SFTP/FTPS.",
                ))
            except ftplib.all_errors:
                pass
            try:
                ftp.quit()
            except ftplib.all_errors:
                try:
                    ftp.close()
                except Exception:  # noqa: BLE001
                    pass
        if not checked:
            return RunOutcome([], "built-in FTP check", "no FTP service found")
        return RunOutcome(findings, f"built-in FTP check (ports {checked})")
