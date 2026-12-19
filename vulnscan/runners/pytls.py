"""Built-in TLS and certificate checker, pure Python (ssl module only).

Detects deprecated protocol support and certificate problems without any
external tool. testssl.sh and sslscan, when installed, add deeper cipher-level
analysis on top of these results.
"""
from __future__ import annotations

import datetime as dt
import socket
import ssl

from ..models import Finding, Severity
from .base import Runner, RunContext, RunOutcome, register

_WEAK = [
    ("TLSv1", ssl.TLSVersion.TLSv1, Severity.MEDIUM),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1, Severity.MEDIUM),
]


def _port_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _weak_protocol_enabled(host: str, port: int, version, timeout: float) -> bool:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
    except ValueError:
        return False  # this Python/OpenSSL cannot offer the old protocol
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except (ssl.SSLError, OSError):
        return False


@register
class TlsCheckRunner(Runner):
    name = "tlscheck"
    category = "tls"
    binary = None
    handles_urls = True
    handles_hosts = True

    def is_available(self) -> tuple[bool, str]:
        return True, ""

    def run(self, ctx: RunContext) -> RunOutcome:
        host = ctx.host
        port = int(ctx.extra.get("tls_port") or 443)
        timeout = float(ctx.extra.get("connect_timeout", 4.0))
        findings: list[Finding] = []

        if not _port_open(host, port, timeout):
            return RunOutcome([], f"built-in TLS check (no service on {port})",
                              f"no TLS service on {port}")

        # 1) certificate validity via a verifying handshake
        try:
            vctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with vctx.wrap_socket(sock, server_hostname=host) as ss:
                    cert = ss.getpeercert()
            self._cert_expiry(cert, host, port, findings)
        except ssl.SSLCertVerificationError as e:
            msg = str(e).lower()
            if "self signed" in msg or "self-signed" in msg:
                sev, title, why = Severity.MEDIUM, "Self-signed TLS certificate", \
                    "The certificate is self-signed and not chained to a trusted CA."
            elif "expired" in msg:
                sev, title, why = Severity.MEDIUM, "Expired TLS certificate", \
                    "The certificate has expired."
            elif "hostname mismatch" in msg or "doesn't match" in msg:
                sev, title, why = Severity.LOW, "TLS certificate hostname mismatch", \
                    "The certificate does not match the requested hostname."
            else:
                sev, title, why = Severity.MEDIUM, "TLS certificate not trusted", \
                    f"Certificate verification failed: {e}"
            findings.append(Finding(
                host=host, port=port, protocol="tcp", service="tls",
                title=title, source_tool="tlscheck", severity=sev,
                description=why, evidence=str(e)[:300],
                remediation="Install a valid certificate issued by a trusted CA and keep it current.",
            ))
        except OSError:
            pass

        # 2) deprecated protocol support
        for label, version, sev in _WEAK:
            if _weak_protocol_enabled(host, port, version, timeout):
                findings.append(Finding(
                    host=host, port=port, protocol="tcp", service="tls",
                    title=f"Deprecated TLS protocol enabled: {label}",
                    source_tool="tlscheck", severity=sev,
                    description=f"The server negotiates the deprecated {label} protocol.",
                    evidence=f"{label} handshake succeeded on {host}:{port}",
                    remediation=f"Disable {label}; offer only TLS 1.2 and TLS 1.3.",
                ))

        return RunOutcome(findings, f"built-in TLS check on {port}")

    def _cert_expiry(self, cert: dict, host: str, port: int, findings: list) -> None:
        not_after = cert.get("notAfter") if cert else None
        if not not_after:
            return
        try:
            expires = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        except ValueError:
            return
        days = (expires - dt.datetime.utcnow()).days
        if days < 0:
            findings.append(Finding(
                host=host, port=port, protocol="tcp", service="tls",
                title="Expired TLS certificate", source_tool="tlscheck",
                severity=Severity.MEDIUM,
                description="The certificate expiry date is in the past.",
                evidence=f"notAfter={not_after}",
                remediation="Renew and deploy a current certificate; automate renewal.",
            ))
        elif days < 30:
            findings.append(Finding(
                host=host, port=port, protocol="tcp", service="tls",
                title="TLS certificate expiring soon", source_tool="tlscheck",
                severity=Severity.LOW,
                description=f"The certificate expires in {days} day(s).",
                evidence=f"notAfter={not_after}",
                remediation="Renew the certificate before it expires and automate renewal.",
            ))
