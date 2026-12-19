"""testssl.sh runner: deep TLS assessment with native severity output.

testssl.sh emits one JSON object per check with its own severity field, so the
runner largely trusts that and only filters out the OK / INFO noise.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile

from ..models import Finding, Severity
from .base import Runner, RunContext, RunOutcome, register

# testssl severities we surface. OK/INFO/DEBUG are dropped as noise.
_KEEP = {"LOW", "MEDIUM", "HIGH", "CRITICAL", "WARN"}

# testssl ids that are scores or per-item enumeration rather than findings.
_NOISE_IDS = {"overall_grade", "grade_cap_reason_1", "grade_cap_reason_2",
              "clientsimulation", "service"}
_NOISE_PREFIXES = ("cipher-tls", "cipher_order-", "cipherlist_",
                   "clientsimulation-", "FS_cipher")


def _find_binary() -> str | None:
    cand = shutil.which("testssl.sh") or shutil.which("testssl")
    if cand:
        return cand
    for p in (
        os.path.expanduser("~/tools/testssl/testssl.sh"),
        "/home/claude/tools/testssl/testssl.sh",
        "/opt/testssl/testssl.sh",
    ):
        if os.path.exists(p):
            return p
    return None


def parse_testssl_json(data: list, host: str, port: int) -> list[Finding]:
    findings: list[Finding] = []
    for item in data:
        sev = str(item.get("severity", "")).upper()
        if sev not in _KEEP:
            continue
        fid = item.get("id", "")
        if fid in _NOISE_IDS or any(fid.startswith(p) for p in _NOISE_PREFIXES):
            continue
        finding_txt = item.get("finding", "")
        cve = item.get("cve", "")
        cves = [c for c in cve.replace(",", " ").split() if c.upper().startswith("CVE-")]
        findings.append(Finding(
            host=host, port=port, protocol="tcp", service="tls",
            title=f"TLS: {fid}".replace("_", " "),
            source_tool="testssl",
            severity=Severity.coerce(sev),
            description=finding_txt,
            evidence=f"[{fid}] {finding_txt}",
            cves=cves,
            remediation="Align the TLS configuration with current best practice (TLS 1.2+/1.3, strong ciphers, valid chain).",
        ))
    return findings


@register
class TestsslRunner(Runner):
    name = "testssl"
    category = "tls"
    binary = None   # located dynamically
    handles_urls = True
    handles_hosts = True

    def is_available(self) -> tuple[bool, str]:
        if _find_binary():
            return True, ""
        return False, "testssl.sh not found (clone from github.com/testssl/testssl.sh)"

    def run(self, ctx: RunContext) -> RunOutcome:
        binary = _find_binary()
        if not binary:
            return RunOutcome([], "", "testssl.sh not found")
        port = int(ctx.extra.get("tls_port") or 443)
        hostport = f"{ctx.host}:{port}"
        # testssl refuses to write to a file that already exists, so hand it a
        # path inside a fresh temp dir rather than creating the file ourselves.
        tmpdir = tempfile.mkdtemp(prefix="vulnscan_testssl_")
        jpath = os.path.join(tmpdir, "out.json")
        argv = ["bash", binary, "--quiet", "--color", "0", "--sneaky",
                "--jsonfile", jpath, "--severity", "LOW", hostport]
        cmd = " ".join(argv)
        try:
            self._exec(argv, ctx.timeout_s)
        except subprocess.TimeoutExpired:
            return RunOutcome([], cmd, "testssl.sh timed out")
        try:
            raw = open(jpath).read() if os.path.exists(jpath) else ""
            data = json.loads(raw) if raw.strip() else []
        except (OSError, json.JSONDecodeError) as e:
            return RunOutcome([], cmd, f"could not parse testssl output: {e}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
        if not data:
            return RunOutcome([], cmd, "testssl.sh produced no output (no TLS service on that port?)")
        return RunOutcome(parse_testssl_json(data, ctx.host, port), cmd)
