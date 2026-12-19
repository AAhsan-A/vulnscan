"""Built-in DNS and email-authentication checker.

Checks a domain for SPF, DMARC and CAA records, and attempts an AXFR zone
transfer against its name servers. Uses dnspython when available. The evaluation
is factored out so it can be tested with stubbed DNS responses.
"""
from __future__ import annotations

import ipaddress

from ..models import Finding, Severity
from .base import Runner, RunContext, RunOutcome, register

try:
    import dns.resolver  # noqa: F401
    import dns.query
    import dns.zone
    _HAVE_DNS = True
except Exception:  # noqa: BLE001
    _HAVE_DNS = False


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def evaluate(domain: str, txt_fn, ns_fn, axfr_fn) -> list[Finding]:
    """Build findings from injectable DNS lookups.

    txt_fn(name) -> list[str]; ns_fn(domain) -> list[str];
    axfr_fn(ns, domain) -> bool (True if a zone transfer succeeded).
    """
    findings: list[Finding] = []

    spf = [t for t in txt_fn(domain) if t.lower().startswith("v=spf1")]
    if not spf:
        findings.append(Finding(
            host=domain, service="dns", title="No SPF record", source_tool="dnscheck",
            severity=Severity.LOW,
            description="The domain has no SPF record, which helps attackers spoof mail from it.",
            evidence=f"No v=spf1 TXT record on {domain}",
            remediation="Publish an SPF TXT record listing authorized mail senders."))

    dmarc = [t for t in txt_fn("_dmarc." + domain) if t.lower().startswith("v=dmarc1")]
    if not dmarc:
        findings.append(Finding(
            host=domain, service="dns", title="No DMARC record", source_tool="dnscheck",
            severity=Severity.MEDIUM,
            description="The domain has no DMARC policy, so receivers cannot enforce anti-spoofing.",
            evidence=f"No v=DMARC1 TXT record at _dmarc.{domain}",
            remediation="Publish a DMARC record, starting at p=none for monitoring then tightening to quarantine or reject."))
    elif any("p=none" in t.lower() for t in dmarc):
        findings.append(Finding(
            host=domain, service="dns", title="DMARC policy is monitor-only (p=none)",
            source_tool="dnscheck", severity=Severity.LOW,
            description="The DMARC policy is set to p=none, which only monitors and does not block spoofed mail.",
            evidence=dmarc[0][:160],
            remediation="Move the DMARC policy to quarantine or reject once monitoring is stable."))

    if not txt_fn("caa:" + domain):  # caller maps CAA via this pseudo-name
        findings.append(Finding(
            host=domain, service="dns", title="No CAA record", source_tool="dnscheck",
            severity=Severity.INFO,
            description="No CAA record restricts which CAs may issue certificates for this domain.",
            evidence=f"No CAA record on {domain}",
            remediation="Publish a CAA record naming the authorized certificate authorities."))

    for ns in ns_fn(domain):
        try:
            if axfr_fn(ns, domain):
                findings.append(Finding(
                    host=domain, service="dns",
                    title=f"DNS zone transfer allowed from {ns}", source_tool="dnscheck",
                    severity=Severity.HIGH,
                    description="The name server allows an AXFR zone transfer, disclosing the full DNS zone.",
                    evidence=f"AXFR succeeded against {ns} for {domain}",
                    remediation="Restrict zone transfers to authorized secondary name servers only."))
        except Exception:  # noqa: BLE001
            continue
    return findings


# -- live dnspython-backed lookups ---------------------------------------

def _txt(name: str) -> list[str]:
    if name.startswith("caa:"):
        try:
            ans = dns.resolver.resolve(name[4:], "CAA")
            return [str(r) for r in ans]
        except Exception:  # noqa: BLE001
            return []
    try:
        ans = dns.resolver.resolve(name, "TXT")
        return ["".join(s.decode() if isinstance(s, bytes) else str(s)
                        for s in r.strings) for r in ans]
    except Exception:  # noqa: BLE001
        return []


def _ns(domain: str) -> list[str]:
    try:
        return [str(r.target).rstrip(".") for r in dns.resolver.resolve(domain, "NS")]
    except Exception:  # noqa: BLE001
        return []


def _axfr(ns: str, domain: str) -> bool:
    try:
        ip = str(dns.resolver.resolve(ns, "A")[0])
        z = dns.zone.from_xfr(dns.query.xfr(ip, domain, timeout=6))
        return z is not None
    except Exception:  # noqa: BLE001
        return False


@register
class DnsCheckRunner(Runner):
    name = "dnscheck"
    category = "dns"
    binary = None
    handles_urls = True
    handles_hosts = True

    def is_available(self) -> tuple[bool, str]:
        if not _HAVE_DNS:
            return False, "python package 'dnspython' is not installed"
        return True, ""

    def applies_to(self, ctx: RunContext) -> tuple[bool, str]:
        if _is_ip(ctx.host):
            return False, "target is an IP address, not a domain"
        return True, ""

    def run(self, ctx: RunContext) -> RunOutcome:
        try:
            findings = evaluate(ctx.host, _txt, _ns, _axfr)
        except Exception as e:  # noqa: BLE001
            return RunOutcome([], "built-in DNS check", f"DNS lookup failed: {e}")
        return RunOutcome(findings, f"built-in DNS check ({ctx.host})")
