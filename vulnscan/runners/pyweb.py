"""Built-in HTTP checker, pure Python (urllib only).

Checks security headers, cookie flags, server banner disclosure, directory
listing and basic technology fingerprinting. nikto and whatweb, when present,
add far deeper web checks; these run everywhere with no dependency.
"""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request

from ..models import Finding, Severity
from .base import Runner, RunContext, RunOutcome, register

_SEC_HEADERS = {
    "content-security-policy": ("Missing Content-Security-Policy header", Severity.LOW),
    "x-frame-options": ("Missing X-Frame-Options header (clickjacking)", Severity.LOW),
    "x-content-type-options": ("Missing X-Content-Type-Options header", Severity.LOW),
    "referrer-policy": ("Missing Referrer-Policy header", Severity.INFO),
    "permissions-policy": ("Missing Permissions-Policy header", Severity.INFO),
}


def _urls_for(ctx: RunContext) -> list[str]:
    if ctx.is_url:
        return [ctx.target]
    return [f"https://{ctx.host}/", f"http://{ctx.host}/"]


def _ctx():
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE   # inspect headers even with a bad cert
    return c


def _auth_headers(ctx) -> dict:
    h = {"User-Agent": "vulnscan/0.6"}
    auth = (ctx.extra or {}).get("http_auth") or {}
    if auth.get("cookie"):
        h["Cookie"] = auth["cookie"]
    if auth.get("authorization"):
        h["Authorization"] = auth["authorization"]
    return h


def _fetch(url: str, timeout: float, headers: dict | None = None):
    req = urllib.request.Request(url, method="GET",
                                 headers=headers or {"User-Agent": "vulnscan/0.6"})
    return urllib.request.urlopen(req, timeout=timeout, context=_ctx())


@register
class WebCheckRunner(Runner):
    name = "webcheck"
    category = "web"
    binary = None
    handles_urls = True
    handles_hosts = True

    def is_available(self) -> tuple[bool, str]:
        return True, ""

    def run(self, ctx: RunContext) -> RunOutcome:
        timeout = float(ctx.extra.get("connect_timeout", 6.0))
        host = ctx.host
        findings: list[Finding] = []
        reached = None
        auth_headers = _auth_headers(ctx)
        for url in _urls_for(ctx):
            try:
                resp = _fetch(url, timeout, auth_headers)
            except (urllib.error.URLError, OSError, ValueError):
                continue
            reached = url
            is_https = url.lower().startswith("https")
            headers = {k.lower(): v for k, v in resp.getheaders()}
            try:
                body = resp.read(4096).decode("latin-1", "replace")
            except OSError:
                body = ""
            port = 443 if is_https else 80

            # security headers
            checks = dict(_SEC_HEADERS)
            if is_https:
                checks["strict-transport-security"] = (
                    "Missing HTTP Strict-Transport-Security (HSTS) header", Severity.LOW)
            for hk, (title, sev) in checks.items():
                if hk not in headers:
                    findings.append(Finding(
                        host=host, port=port, protocol="tcp", service="http",
                        title=title, source_tool="webcheck", severity=sev,
                        description=f"The response from {url} does not set the {hk} header.",
                        evidence=f"{url} response headers do not include '{hk}'",
                        remediation=f"Add the {hk} response header with an appropriate policy.",
                    ))

            # server banner / tech fingerprint
            server = headers.get("server", "")
            powered = headers.get("x-powered-by", "")
            tech = ", ".join(x for x in [server, powered] if x)
            if tech:
                findings.append(Finding(
                    host=host, port=port, protocol="tcp", service="http",
                    title="Server technology disclosed in headers",
                    source_tool="webcheck", severity=Severity.INFO,
                    description="The server reveals software and version details in its headers.",
                    evidence=f"Server: {server}  X-Powered-By: {powered}".strip(),
                    remediation="Suppress or genericize the Server and X-Powered-By headers.",
                ))

            # insecure cookies
            for raw in resp.getheaders():
                if raw[0].lower() == "set-cookie":
                    cookie = raw[1]
                    flags_missing = []
                    if "secure" not in cookie.lower():
                        flags_missing.append("Secure")
                    if "httponly" not in cookie.lower():
                        flags_missing.append("HttpOnly")
                    if flags_missing:
                        name = cookie.split("=")[0]
                        findings.append(Finding(
                            host=host, port=port, protocol="tcp", service="http",
                            title=f"Cookie without {' and '.join(flags_missing)} flag",
                            source_tool="webcheck", severity=Severity.LOW,
                            description=f"Cookie '{name}' is set without the {' and '.join(flags_missing)} attribute.",
                            evidence=cookie[:200],
                            remediation="Set the Secure and HttpOnly attributes on session cookies.",
                        ))

            # directory listing
            if "index of /" in body.lower():
                findings.append(Finding(
                    host=host, port=port, protocol="tcp", service="http",
                    title="Directory listing enabled", source_tool="webcheck",
                    severity=Severity.MEDIUM,
                    description="The server returns an automatic directory index.",
                    evidence="Response body contains 'Index of /'",
                    remediation="Disable automatic directory indexing on the web server.",
                ))

            # permissive CORS
            acao = headers.get("access-control-allow-origin", "")
            acac = headers.get("access-control-allow-credentials", "").lower()
            if acao == "*":
                sev = Severity.MEDIUM if acac == "true" else Severity.LOW
                findings.append(Finding(
                    host=host, port=port, protocol="tcp", service="http",
                    title="Permissive CORS policy (Access-Control-Allow-Origin: *)",
                    source_tool="webcheck", severity=sev,
                    description="The server allows any origin via CORS" + (" together with credentials, which is dangerous." if acac == "true" else "."),
                    evidence=f"Access-Control-Allow-Origin: * (credentials: {acac or 'not set'})",
                    remediation="Restrict Access-Control-Allow-Origin to trusted origins; never combine '*' with credentials.",
                ))

            # cookie SameSite
            for raw in resp.getheaders():
                if raw[0].lower() == "set-cookie" and "samesite" not in raw[1].lower():
                    findings.append(Finding(
                        host=host, port=port, protocol="tcp", service="http",
                        title="Cookie without SameSite attribute", source_tool="webcheck",
                        severity=Severity.LOW,
                        description=f"Cookie '{raw[1].split('=')[0]}' has no SameSite attribute, weakening CSRF defenses.",
                        evidence=raw[1][:200],
                        remediation="Set SameSite=Lax or Strict on cookies.",
                    ))

            # dangerous HTTP methods via OPTIONS
            try:
                oreq = urllib.request.Request(url, method="OPTIONS",
                                              headers=auth_headers)
                oresp = urllib.request.urlopen(oreq, timeout=timeout, context=_ctx())
                allow = (dict((k.lower(), v) for k, v in oresp.getheaders())
                         .get("allow", ""))
            except (urllib.error.URLError, OSError, ValueError):
                allow = ""
            risky = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH")
                     if m in allow.upper()]
            if risky:
                sev = Severity.MEDIUM if ("PUT" in risky or "DELETE" in risky or "TRACE" in risky) else Severity.LOW
                findings.append(Finding(
                    host=host, port=port, protocol="tcp", service="http",
                    title=f"Risky HTTP methods enabled: {', '.join(risky)}",
                    source_tool="webcheck", severity=sev,
                    description="The web server advertises HTTP methods that can allow file upload, deletion or cross-site tracing.",
                    evidence=f"Allow: {allow}",
                    remediation="Disable unused HTTP methods; in particular PUT, DELETE and TRACE.",
                ))
            break  # first reachable URL is enough

        cmd = f"built-in HTTP check ({reached})" if reached else "built-in HTTP check"
        if reached is None:
            return RunOutcome([], cmd, "no reachable HTTP(S) endpoint")
        return RunOutcome(findings, cmd)
