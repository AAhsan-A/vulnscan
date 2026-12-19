"""Configuration and engagement scope enforcement.

The scope allow-list is a safety control, not a convenience feature. A scan is
refused before any packet is sent if the target is not explicitly in scope, so
the tool cannot be pointed at a system by accident or by editing a single CLI
argument.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import yaml


class ScopeError(Exception):
    """Raised when a target falls outside the authorized engagement scope."""


# Built-in pure-Python scanners first (always available, no external tools),
# then the optional external tools that activate when installed.
DEFAULT_RUNNERS = ["portscan", "tlscheck", "webcheck", "webdiscover", "webactive",
                   "ftpcheck", "smtpcheck", "dnscheck", "sshaudit",
                   "nmap", "sslscan", "testssl", "nikto", "whatweb", "nuclei"]

# Scan profiles map a friendly name to a runner subset, like a Nessus policy.
PROFILES: dict[str, list[str]] = {
    "full": DEFAULT_RUNNERS,
    "quick": ["portscan", "tlscheck", "webcheck"],
    "network": ["portscan", "ftpcheck", "smtpcheck", "nmap"],
    "web": ["webcheck", "webdiscover", "webactive", "nikto", "whatweb", "nuclei", "tlscheck"],
    "tls": ["tlscheck", "sslscan", "testssl"],
    "dns": ["dnscheck"],
    "credentialed": ["portscan", "sshaudit"],
}


@dataclass
class Config:
    scope: list[str] = field(default_factory=list)
    runners: list[str] = field(default_factory=lambda: list(DEFAULT_RUNNERS))
    assessor: str = ""
    organization: str = ""
    timeout_s: int = 600
    max_parallel: int = 4
    max_hosts: int = 256
    port_profile: str = "common"   # common | full
    connect_timeout: float = 4.0   # per-connection timeout; raise on slow links
    nmap_args: str = "-sV -sC -T4 -Pn"
    allow_private_only: bool = False
    require_scope: bool = True      # when False, any entered target is allowed
    ssh_creds: dict | None = None  # transient per-scan SSH credentials, never stored
    http_auth: dict | None = None  # transient per-scan web auth header/cookie

    @classmethod
    def load(cls, path: str | Path | None) -> "Config":
        if path is None:
            return cls()
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"config file not found: {p}")
        data = yaml.safe_load(p.read_text()) or {}
        known = {f: data[f] for f in cls.__dataclass_fields__ if f in data}
        return cls(**known)

    # -- scope enforcement ------------------------------------------------

    def _host_of(self, target: str) -> str:
        """Extract a bare host from a target that may be a URL or host:port."""
        t = target.strip()
        if "://" in t:
            return urlparse(t).hostname or t
        # host:port (but leave IPv6 literals alone)
        if t.count(":") == 1 and not t.startswith("["):
            return t.split(":")[0]
        return t

    def in_scope(self, target: str) -> bool:
        if not self.scope:
            return False
        host = self._host_of(target)

        # If the target itself is a network (CIDR), it is in scope when it is a
        # subnet of, or equal to, any network in the scope list.
        try:
            target_net = ipaddress.ip_network(host, strict=False)
            if target_net.num_addresses > 1:
                for entry in self.scope:
                    try:
                        snet = ipaddress.ip_network(entry.strip(), strict=False)
                    except ValueError:
                        continue
                    if target_net.subnet_of(snet):
                        return True
                return False
        except ValueError:
            pass
        candidates = {host}
        # Resolve hostnames so a scope of IP ranges still matches a DNS name.
        try:
            resolved = socket.gethostbyname(host)
            candidates.add(resolved)
        except OSError:
            resolved = None

        for entry in self.scope:
            entry = entry.strip()
            if not entry:
                continue
            # Normalize the scope entry the same way as the target, so a URL or
            # host:port typed into the scope box (e.g. http://example.com/)
            # still matches a target on the same host.
            entry_host = self._host_of(entry)
            if entry_host.lower() == host.lower():
                return True
            # CIDR / IP range match (entry is a network)
            try:
                net = ipaddress.ip_network(entry, strict=False)
                for cand in candidates:
                    try:
                        if ipaddress.ip_address(cand) in net:
                            return True
                    except ValueError:
                        continue
                continue
            except ValueError:
                pass
            # entry is a hostname; match if it resolves to the same address
            try:
                if socket.gethostbyname(entry_host) in candidates:
                    return True
            except OSError:
                pass
        return False

    def assert_in_scope(self, target: str) -> None:
        if not self.require_scope:
            return  # operator-responsibility mode: any entered target is allowed
        if not self.in_scope(target):
            raise ScopeError(
                f"target '{target}' is not in the authorized scope. "
                f"Add it to the scope list in your config before scanning. "
                f"Current scope: {self.scope or '(empty)'}"
            )


SAMPLE_CONFIG = """\
# vulnscan engagement configuration
#
# scope is an allow-list. A scan is refused unless the target matches one of
# these entries. Only list hosts, IPs or CIDR ranges you own or have written
# permission to test.
scope:
  - 127.0.0.1
  - 192.168.56.0/24
  - localhost

# metadata printed on the report cover
assessor: ""
organization: ""

# which scanners to attempt. The first three are built in and always run with
# no external tools. The rest activate automatically when the tool is installed
# and are otherwise skipped and noted in the report.
runners:
  - portscan      # built-in TCP port and banner scan
  - tlscheck      # built-in TLS and certificate check
  - webcheck      # built-in HTTP header and fingerprint check
  - nmap
  - sslscan
  - testssl
  - nikto
  - whatweb
  - nuclei

# global settings
timeout_s: 600
max_parallel: 4
nmap_args: "-sV -sC -T4 -Pn"
"""
