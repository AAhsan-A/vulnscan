"""sslscan runner: TLS configuration and certificate weaknesses."""
from __future__ import annotations

import subprocess
import xml.etree.ElementTree as ET

from ..models import Finding, Severity
from .base import Runner, RunContext, RunOutcome, register

_WEAK_PROTOCOLS = {"SSLv2": Severity.CRITICAL, "SSLv3": Severity.HIGH,
                   "TLSv1.0": Severity.MEDIUM, "TLSv1.1": Severity.MEDIUM}


def _target_hostport(ctx: RunContext) -> str:
    port = ctx.extra.get("tls_port") or 443
    return f"{ctx.host}:{port}"


def parse_sslscan_xml(xml_text: str, host: str, port: int) -> list[Finding]:
    findings: list[Finding] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return findings

    for test in root.iter("ssltest"):
        # enabled weak protocols
        for proto in test.findall("protocol"):
            name = f"{proto.get('type', '').upper()}v{proto.get('version')}" \
                if proto.get("type") else ""
            label = f"{proto.get('type', '').upper()}{proto.get('version', '')}"
            label = label.replace("TLS", "TLSv").replace("SSL", "SSLv")
            if proto.get("enabled") == "1":
                for weak, sev in _WEAK_PROTOCOLS.items():
                    if weak.replace(".", "") in label.replace(".", ""):
                        findings.append(Finding(
                            host=host, port=port, protocol="tcp", service="tls",
                            title=f"Weak TLS protocol enabled: {weak}",
                            source_tool="sslscan", severity=sev,
                            description=f"The server negotiates the deprecated {weak} protocol.",
                            evidence=f"{weak} enabled on {host}:{port}",
                            remediation=f"Disable {weak} and offer only TLS 1.2 and TLS 1.3.",
                        ))

        # weak ciphers
        for cipher in test.findall("cipher"):
            strength = (cipher.get("strength") or "").lower()
            name = cipher.get("cipher", "")
            if strength in ("null", "weak") or "RC4" in name or "DES" in name or "EXPORT" in name:
                findings.append(Finding(
                    host=host, port=port, protocol="tcp", service="tls",
                    title=f"Weak cipher suite offered: {name}",
                    source_tool="sslscan", severity=Severity.MEDIUM,
                    description=f"The server accepts the weak cipher {name} (strength: {strength or 'weak'}).",
                    evidence=f"{name} accepted at {host}:{port}",
                    remediation="Remove weak cipher suites; prefer AEAD suites such as AES-GCM and ChaCha20-Poly1305.",
                ))

        # certificate problems
        cert = test.find("certificate") or test.find("certificates/certificate")
        if cert is not None:
            expired = cert.find("expired")
            if expired is not None and (expired.text or "").strip().lower() == "true":
                findings.append(Finding(
                    host=host, port=port, protocol="tcp", service="tls",
                    title="Expired TLS certificate",
                    source_tool="sslscan", severity=Severity.MEDIUM,
                    description="The presented certificate is expired.",
                    evidence=f"Expired certificate at {host}:{port}",
                    remediation="Renew and deploy a valid certificate; automate renewal.",
                ))
            ss = cert.find("self-signed")
            if ss is not None and (ss.text or "").strip().lower() == "true":
                findings.append(Finding(
                    host=host, port=port, protocol="tcp", service="tls",
                    title="Self-signed TLS certificate",
                    source_tool="sslscan", severity=Severity.MEDIUM,
                    description="The certificate is self-signed and not chained to a trusted CA.",
                    evidence=f"Self-signed certificate at {host}:{port}",
                    remediation="Install a certificate issued by a trusted certificate authority.",
                ))
    return findings


@register
class SslscanRunner(Runner):
    name = "sslscan"
    category = "tls"
    binary = "sslscan"
    handles_urls = True
    handles_hosts = True

    def run(self, ctx: RunContext) -> RunOutcome:
        hostport = _target_hostport(ctx)
        port = int(hostport.rsplit(":", 1)[1])
        argv = ["sslscan", "--no-colour", f"--xml=-", hostport]
        cmd = " ".join(argv)
        try:
            proc = self._exec(argv, ctx.timeout_s)
        except subprocess.TimeoutExpired:
            return RunOutcome([], cmd, "sslscan timed out")
        if not proc.stdout.strip():
            return RunOutcome([], cmd, proc.stderr.strip()[:400] or "no TLS service / no output")
        return RunOutcome(parse_sslscan_xml(proc.stdout, ctx.host, port), cmd)
