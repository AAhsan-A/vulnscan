"""nmap runner: service/version discovery plus default NSE scripts."""
from __future__ import annotations

import subprocess
import xml.etree.ElementTree as ET

from ..models import Finding, Severity
from .base import Runner, RunContext, RunOutcome, register

# NSE scripts whose presence usually indicates a real weakness, with a baseline
# severity. The scoring layer may still adjust these.
_RISKY_SCRIPTS = {
    "ssl-poodle": Severity.HIGH,
    "ssl-heartbleed": Severity.CRITICAL,
    "ssl-dh-params": Severity.MEDIUM,
    "ftp-anon": Severity.HIGH,
    "http-dombased-xss": Severity.HIGH,
    "http-sql-injection": Severity.CRITICAL,
    "http-csrf": Severity.MEDIUM,
    "smb-vuln-ms17-010": Severity.CRITICAL,
    "http-git": Severity.MEDIUM,
    "http-config-backup": Severity.MEDIUM,
    "vulners": Severity.MEDIUM,
}


def parse_nmap_xml(xml_text: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return findings

    for host in root.findall("host"):
        addr_el = host.find("address")
        host_ip = addr_el.get("addr") if addr_el is not None else "unknown"
        hostname_el = host.find("hostnames/hostname")
        label = hostname_el.get("name") if hostname_el is not None else host_ip

        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            portid = int(port.get("portid"))
            proto = port.get("protocol", "tcp")
            svc = port.find("service")
            service_name = svc.get("name") if svc is not None else ""
            product = svc.get("product", "") if svc is not None else ""
            version = svc.get("version", "") if svc is not None else ""
            banner = " ".join(x for x in [product, version] if x).strip()

            findings.append(Finding(
                host=label,
                port=portid,
                protocol=proto,
                service=service_name,
                title=f"Open port {portid}/{proto}: {service_name or 'unknown service'}",
                source_tool="nmap",
                severity=Severity.INFO,
                description=(
                    f"Service '{service_name}' is reachable on {portid}/{proto}."
                    + (f" Detected software: {banner}." if banner else "")
                ),
                evidence=banner or f"{service_name} on {portid}/{proto}",
                remediation=(
                    "Confirm this service is intended to be exposed. Restrict "
                    "access with a firewall or network ACL if it is not."
                ),
            ))

            # NSE script output attached to this port
            for script in port.findall("script"):
                sid = script.get("id", "")
                output = (script.get("output") or "").strip()
                if not output:
                    continue
                base_sev = _RISKY_SCRIPTS.get(sid, Severity.INFO)
                findings.append(Finding(
                    host=label,
                    port=portid,
                    protocol=proto,
                    service=service_name,
                    title=f"nmap script '{sid}' on {portid}/{proto}",
                    source_tool="nmap",
                    severity=base_sev,
                    description=f"Output from the NSE script {sid}.",
                    evidence=output[:1200],
                    remediation=(
                        "Review the script output and remediate the underlying "
                        "weakness it reports."
                    ),
                ))

        # host-level scripts (e.g. smb-vuln-*)
        for script in host.findall("hostscript/script"):
            sid = script.get("id", "")
            output = (script.get("output") or "").strip()
            if not output:
                continue
            base_sev = _RISKY_SCRIPTS.get(sid, Severity.LOW)
            findings.append(Finding(
                host=label,
                title=f"nmap host script '{sid}'",
                source_tool="nmap",
                severity=base_sev,
                description=f"Output from the host-level NSE script {sid}.",
                evidence=output[:1200],
            ))
    return findings


@register
class NmapRunner(Runner):
    name = "nmap"
    category = "network"
    binary = "nmap"
    handles_urls = True    # we strip the URL down to a host
    handles_hosts = True

    def run(self, ctx: RunContext) -> RunOutcome:
        extra_args = ctx.extra.get("nmap_args", "-sV -sC -T4 -Pn").split()
        argv = ["nmap", *extra_args, "-oX", "-", ctx.host]
        cmd = " ".join(argv)
        try:
            proc = self._exec(argv, ctx.timeout_s)
        except subprocess.TimeoutExpired:
            return RunOutcome([], cmd, "nmap timed out")
        if proc.returncode not in (0, 1):
            return RunOutcome([], cmd, proc.stderr.strip()[:400])
        return RunOutcome(parse_nmap_xml(proc.stdout), cmd)
