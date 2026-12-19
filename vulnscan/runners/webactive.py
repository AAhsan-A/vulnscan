"""Active web vulnerability checks, pure Python.

Injects benign probe values into URL query parameters and looks for reflected
cross-site scripting, SQL error signatures (error-based SQL injection) and open
redirects. Only runs against web targets, honours any authentication header set
for the scan, and keeps the request volume small. Active testing of this kind is
standard web-scanner behaviour and should only be run against systems you are
authorized to test.
"""
from __future__ import annotations

import ssl
import urllib.error
import urllib.parse
import urllib.request

from ..models import Finding, Severity
from .base import Runner, RunContext, RunOutcome, register

_XSS_MARK = "vulnscanx9"
_XSS_PAYLOAD = f"{_XSS_MARK}<script>alert(1)</script>"
_SQL_PAYLOAD = "'\""
_REDIR_HOST = "vulnscan-redirect.example"
_REDIR_PAYLOAD = f"https://{_REDIR_HOST}/"

_SQL_ERRORS = (
    "you have an error in your sql syntax", "warning: mysql", "mysql_fetch",
    "unclosed quotation mark", "quoted string not properly terminated",
    "ora-01756", "ora-00933", "sqlite3::", "sqlite error", "pg::syntaxerror",
    "psql: error", "odbc sql server driver", "microsoft ole db provider for sql",
    "sqlstate[", "syntax error at or near",
)
_COMMON_PARAMS = ["q", "id", "search", "page", "name", "cat", "item"]
_REDIR_PARAMS = {"url", "redirect", "next", "return", "returnurl", "dest", "r", "u"}


def _ctx():
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


def sql_error_present(body: str) -> bool:
    low = body.lower()
    return any(sig in low for sig in _SQL_ERRORS)


def xss_reflected(body: str) -> bool:
    return _XSS_PAYLOAD in body


def is_open_redirect(status: int, location: str) -> bool:
    if status not in (301, 302, 303, 307, 308):
        return False
    loc = (location or "").lower()
    return loc.startswith(_REDIR_PAYLOAD.lower()) or loc.startswith("//" + _REDIR_HOST)


@register
class WebActiveRunner(Runner):
    name = "webactive"
    category = "web"
    binary = None
    handles_urls = True
    handles_hosts = True

    def is_available(self) -> tuple[bool, str]:
        return True, ""

    def _headers(self, ctx):
        h = {"User-Agent": "vulnscan/0.6"}
        auth = (ctx.extra or {}).get("http_auth") or {}
        if auth.get("cookie"):
            h["Cookie"] = auth["cookie"]
        if auth.get("authorization"):
            h["Authorization"] = auth["authorization"]
        return h

    def _get(self, url, headers, timeout, allow_redirect=True):
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = (urllib.request.build_opener()
                  if allow_redirect else urllib.request.build_opener(_NoRedirect))
        req = urllib.request.Request(url, headers=headers)
        try:
            resp = opener.open(req, timeout=timeout)
            return resp.getcode(), resp.headers, resp.read(20000).decode("latin-1", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.headers, ""
        except (urllib.error.URLError, OSError, ValueError):
            return None, None, ""

    def run(self, ctx: RunContext) -> RunOutcome:
        timeout = float(ctx.extra.get("connect_timeout", 6.0))
        headers = self._headers(ctx)
        # determine a base URL
        if ctx.is_url:
            base = ctx.target
        else:
            base = f"http://{ctx.host}/"
        parsed = urllib.parse.urlparse(base)
        if not parsed.scheme:
            base = "http://" + base
            parsed = urllib.parse.urlparse(base)

        # confirm reachability first
        code, _h, _b = self._get(base, headers, timeout)
        if code is None:
            return RunOutcome([], "active web checks", "no reachable HTTP(S) endpoint")

        host = ctx.host
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        findings: list[Finding] = []

        # parameters to test: those already in the URL, else common names
        existing = urllib.parse.parse_qs(parsed.query)
        params = list(existing.keys()) or _COMMON_PARAMS
        base_noq = parsed._replace(query="").geturl()

        def build(param, value):
            q = {k: v[0] for k, v in existing.items()}
            q[param] = value
            return base_noq + "?" + urllib.parse.urlencode(q)

        tested = 0
        for param in params[:8]:
            # reflected XSS
            _, _hh, body = self._get(build(param, _XSS_PAYLOAD), headers, timeout)
            if body and xss_reflected(body):
                findings.append(Finding(
                    host=host, port=port, protocol="tcp", service="http",
                    title=f"Reflected XSS in parameter '{param}'",
                    source_tool="webactive", severity=Severity.HIGH,
                    description="A script payload submitted in this parameter is reflected unencoded in the response, indicating cross-site scripting.",
                    evidence=f"{param}={_XSS_PAYLOAD} reflected in response body",
                    cwe="CWE-79", owasp="A03:2021 Injection",
                    remediation="Context-encode output and validate input; apply a Content-Security-Policy.",
                ))
            # error-based SQLi
            _, _hh, body = self._get(build(param, _SQL_PAYLOAD), headers, timeout)
            if body and sql_error_present(body):
                findings.append(Finding(
                    host=host, port=port, protocol="tcp", service="http",
                    title=f"Possible SQL injection in parameter '{param}'",
                    source_tool="webactive", severity=Severity.CRITICAL,
                    description="A single quote in this parameter triggers a database error, indicating the input reaches a SQL query unsanitized.",
                    evidence=f"{param}=' produced a SQL error signature in the response",
                    cwe="CWE-89", owasp="A03:2021 Injection",
                    remediation="Use parameterized queries / prepared statements and validate input.",
                ))
            # open redirect
            if param.lower() in _REDIR_PARAMS:
                status, h2, _ = self._get(build(param, _REDIR_PAYLOAD), headers,
                                          timeout, allow_redirect=False)
                loc = h2.get("Location", "") if h2 else ""
                if status and is_open_redirect(status, loc):
                    findings.append(Finding(
                        host=host, port=port, protocol="tcp", service="http",
                        title=f"Open redirect in parameter '{param}'",
                        source_tool="webactive", severity=Severity.MEDIUM,
                        description="This parameter redirects to an attacker-supplied external URL, usable for phishing.",
                        evidence=f"{param}={_REDIR_PAYLOAD} -> Location: {loc}",
                        cwe="CWE-601", owasp="A01:2021 Broken Access Control",
                        remediation="Allow redirects only to a vetted allow-list of paths or hosts.",
                    ))
            tested += 1
        return RunOutcome(findings, f"active web checks ({tested} parameters)")
