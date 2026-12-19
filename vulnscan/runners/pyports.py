"""Built-in TCP port and banner scanner, written in pure Python.

Needs no external tools, so it runs on Windows, macOS and Linux out of the box.
When nmap is also installed its deeper service and script detection supplements
these results; the two are deduplicated downstream.
"""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor

from ..models import Finding, Severity
from .base import Runner, RunContext, RunOutcome, register

# A focused set of common ports with their usual service and a risk hint for
# plaintext or frequently exposed services.
COMMON_PORTS: dict[int, tuple[str, Severity]] = {
    21: ("ftp", Severity.MEDIUM), 22: ("ssh", Severity.INFO),
    23: ("telnet", Severity.HIGH), 25: ("smtp", Severity.INFO),
    53: ("dns", Severity.INFO), 80: ("http", Severity.INFO),
    110: ("pop3", Severity.LOW), 111: ("rpcbind", Severity.LOW),
    135: ("msrpc", Severity.MEDIUM), 139: ("netbios-ssn", Severity.MEDIUM),
    143: ("imap", Severity.LOW), 161: ("snmp", Severity.MEDIUM),
    389: ("ldap", Severity.LOW), 443: ("https", Severity.INFO),
    445: ("microsoft-ds", Severity.HIGH), 465: ("smtps", Severity.INFO),
    587: ("submission", Severity.INFO), 636: ("ldaps", Severity.INFO),
    993: ("imaps", Severity.INFO), 995: ("pop3s", Severity.INFO),
    1433: ("mssql", Severity.MEDIUM), 1521: ("oracle", Severity.MEDIUM),
    2049: ("nfs", Severity.MEDIUM), 2375: ("docker", Severity.HIGH),
    3000: ("http-alt", Severity.INFO), 3306: ("mysql", Severity.MEDIUM),
    3389: ("rdp", Severity.HIGH), 5432: ("postgresql", Severity.MEDIUM),
    5601: ("kibana", Severity.MEDIUM), 5900: ("vnc", Severity.HIGH),
    5984: ("couchdb", Severity.MEDIUM), 6379: ("redis", Severity.HIGH),
    7001: ("weblogic", Severity.MEDIUM), 8000: ("http-alt", Severity.INFO),
    8008: ("http-alt", Severity.INFO), 8080: ("http-proxy", Severity.INFO),
    8081: ("http-alt", Severity.INFO), 8443: ("https-alt", Severity.INFO),
    8888: ("http-alt", Severity.INFO), 9000: ("http-alt", Severity.INFO),
    9200: ("elasticsearch", Severity.HIGH), 9300: ("elasticsearch", Severity.MEDIUM),
    11211: ("memcached", Severity.HIGH), 27017: ("mongodb", Severity.HIGH),
}

_PLAINTEXT = {21, 23, 25, 80, 110, 143, 161, 8080}


def _probe(host: str, port: int, timeout: float) -> tuple[int, bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            banner = ""
            try:
                # for HTTP-ish ports, nudge the server to answer
                if port in (80, 8080, 8000, 8888, 8081, 3000, 9000):
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                data = s.recv(160)
                banner = data.decode("latin-1", "replace").strip()
            except (socket.timeout, OSError):
                banner = ""
        return port, True, banner
    except (socket.timeout, ConnectionRefusedError, OSError):
        return port, False, ""


@register
class PortScanRunner(Runner):
    name = "portscan"
    category = "network"
    binary = None            # pure python, always available
    handles_urls = True
    handles_hosts = True

    def is_available(self) -> tuple[bool, str]:
        return True, ""

    def run(self, ctx: RunContext) -> RunOutcome:
        profile = ctx.extra.get("port_profile", "common")
        if profile == "full":
            ports = list(range(1, 65536))
            workers, timeout = 300, min(float(ctx.extra.get("connect_timeout", 1.0)), 0.6)
        else:
            ports = sorted(COMMON_PORTS)
            workers, timeout = 64, float(ctx.extra.get("connect_timeout", 1.0))
        findings: list[Finding] = []
        host = ctx.host
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = pool.map(lambda p: _probe(host, p, timeout), ports)
            for port, is_open, banner in results:
                if not is_open:
                    continue
                service, sev = COMMON_PORTS.get(port, ("unknown", Severity.INFO))
                desc = f"TCP port {port} ({service}) is open and reachable."
                if port in _PLAINTEXT:
                    desc += " This service is commonly unencrypted; confirm sensitive data is not exposed in cleartext."
                findings.append(Finding(
                    host=host, port=port, protocol="tcp", service=service,
                    title=f"Open port {port}/tcp: {service}",
                    source_tool="portscan", severity=sev,
                    description=desc,
                    evidence=(banner[:300] if banner else f"{service} on {port}/tcp"),
                    remediation=("Confirm the service must be exposed. Restrict access with a "
                                 "host or network firewall and disable it if unused."),
                ))
        return RunOutcome(findings, f"built-in TCP connect scan ({len(ports)} ports)")
