"""Built-in web content discovery, pure Python.

Probes a focused list of commonly exposed paths (version-control directories,
environment and backup files, status endpoints and admin panels) and reports
the ones that are reachable. A baseline request to a random path is taken first
so that servers with a catch-all 200 response do not produce false positives.
"""
from __future__ import annotations

import random
import ssl
import string
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from ..models import Finding, Severity
from .base import Runner, RunContext, RunOutcome, register

# path -> (title, severity). Severity reflects the impact of exposure.
PATHS: dict[str, tuple[str, Severity]] = {
    "/.env": ("Exposed .env environment file", Severity.CRITICAL),
    "/.git/config": ("Exposed .git repository", Severity.HIGH),
    "/.git/HEAD": ("Exposed .git repository", Severity.HIGH),
    "/.svn/entries": ("Exposed .svn repository", Severity.HIGH),
    "/.aws/credentials": ("Exposed AWS credentials file", Severity.CRITICAL),
    "/.ssh/id_rsa": ("Exposed SSH private key", Severity.CRITICAL),
    "/backup.zip": ("Exposed backup archive", Severity.HIGH),
    "/backup.sql": ("Exposed database backup", Severity.HIGH),
    "/database.sql": ("Exposed database backup", Severity.HIGH),
    "/dump.sql": ("Exposed database dump", Severity.HIGH),
    "/.DS_Store": ("Exposed .DS_Store file", Severity.LOW),
    "/web.config": ("Exposed web.config", Severity.MEDIUM),
    "/config.php.bak": ("Exposed config backup", Severity.MEDIUM),
    "/phpinfo.php": ("Exposed phpinfo() page", Severity.MEDIUM),
    "/info.php": ("Exposed phpinfo() page", Severity.MEDIUM),
    "/server-status": ("Apache server-status exposed", Severity.MEDIUM),
    "/server-info": ("Apache server-info exposed", Severity.MEDIUM),
    "/actuator/health": ("Spring Boot Actuator exposed", Severity.MEDIUM),
    "/actuator/env": ("Spring Boot Actuator env exposed", Severity.HIGH),
    "/.htaccess": ("Exposed .htaccess", Severity.LOW),
    "/robots.txt": ("robots.txt present", Severity.INFO),
    "/.well-known/security.txt": ("security.txt present", Severity.INFO),
    "/admin": ("Admin interface reachable", Severity.LOW),
    "/administrator": ("Admin interface reachable", Severity.LOW),
    "/wp-admin/": ("WordPress admin reachable", Severity.LOW),
    "/phpmyadmin/": ("phpMyAdmin reachable", Severity.MEDIUM),
    "/.git/": ("Exposed .git directory listing", Severity.HIGH),
    "/wp-login.php": ("WordPress login reachable", Severity.INFO),
}


def _ctx():
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


def _request(url: str, timeout: float, headers: dict | None = None):
    req = urllib.request.Request(url, method="GET",
                                 headers=headers or {"User-Agent": "vulnscan/0.6"})
    try:
        resp = urllib.request.urlopen(req, timeout=timeout, context=_ctx())
        body = resp.read(2048)
        return resp.status, len(body), body
    except urllib.error.HTTPError as e:
        return e.code, 0, b""
    except (urllib.error.URLError, OSError, ValueError):
        return None, 0, b""


def _base_urls(ctx: RunContext) -> list[str]:
    if ctx.is_url:
        base = ctx.target.rstrip("/")
        return [base]
    return [f"https://{ctx.host}", f"http://{ctx.host}"]


@register
class WebDiscoverRunner(Runner):
    name = "webdiscover"
    category = "web"
    binary = None
    handles_urls = True
    handles_hosts = True

    def is_available(self) -> tuple[bool, str]:
        return True, ""

    def run(self, ctx: RunContext) -> RunOutcome:
        timeout = float(ctx.extra.get("connect_timeout", 6.0))
        auth = (ctx.extra or {}).get("http_auth") or {}
        headers = {"User-Agent": "vulnscan/0.6"}
        if auth.get("cookie"):
            headers["Cookie"] = auth["cookie"]
        if auth.get("authorization"):
            headers["Authorization"] = auth["authorization"]
        for base in _base_urls(ctx):
            # baseline: a random path should 404; capture its signature
            rnd = "/" + "".join(random.choices(string.ascii_lowercase, k=16))
            b_status, b_len, _ = _request(base + rnd, timeout, headers)
            if b_status is None:
                continue  # host not reachable on this scheme, try next
            findings = self._probe(base, b_status, b_len, timeout, headers)
            return RunOutcome(findings, f"built-in content discovery ({base})")
        return RunOutcome([], "built-in content discovery", "no reachable HTTP(S) endpoint")

    def _probe(self, base: str, b_status: int, b_len: int, timeout: float,
               headers: dict) -> list[Finding]:
        host = base.split("://", 1)[-1].split("/")[0].split(":")[0]
        port = 443 if base.lower().startswith("https") else 80
        findings: list[Finding] = []

        def check(item):
            path, (title, sev) = item
            status, length, _ = _request(base + path, timeout, headers)
            if status is None:
                return None
            # treat as a hit only when it is reachable and differs from the
            # baseline catch-all response
            hit = False
            if status in (200, 401, 403):
                if status != b_status or abs(length - b_len) > 64:
                    hit = True
            if not hit:
                return None
            note = "" if status == 200 else f" (HTTP {status})"
            return Finding(
                host=host, port=port, protocol="tcp", service="http",
                title=title + note, source_tool="webdiscover", severity=sev,
                description=f"The path {path} is reachable (HTTP {status}) and may expose sensitive data or functionality.",
                evidence=f"{base}{path} -> HTTP {status}, {length} bytes",
                remediation="Remove or restrict access to this path; it should not be reachable from untrusted networks.",
            )

        with ThreadPoolExecutor(max_workers=16) as pool:
            for res in pool.map(check, PATHS.items()):
                if res is not None:
                    findings.append(res)
        return findings
