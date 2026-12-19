"""whatweb runner: web technology fingerprinting (informational)."""
from __future__ import annotations

import json
import subprocess

from ..models import Finding, Severity
from .base import Runner, RunContext, RunOutcome, register

# Plugins whose presence is worth reporting as more than pure info.
_NOTABLE = {
    "X-Frame-Options": ("Missing or weak X-Frame-Options", Severity.LOW),
    "Strict-Transport-Security": ("HSTS status", Severity.INFO),
}


def parse_whatweb_json(text: str, fallback_host: str) -> list[Finding]:
    findings: list[Finding] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or not line.startswith(("[", "{")):
            continue
        try:
            records = json.loads(line) if line.startswith("[") else [json.loads(line)]
        except json.JSONDecodeError:
            continue
        for rec in records:
            target = rec.get("target", fallback_host)
            plugins = rec.get("plugins", {})
            techs = []
            for name, meta in plugins.items():
                ver = ""
                if isinstance(meta, dict) and meta.get("version"):
                    ver = " " + ",".join(str(v) for v in meta["version"])
                techs.append(f"{name}{ver}")
            if techs:
                findings.append(Finding(
                    host=fallback_host, port=rec.get("http_status") and 80 or 80,
                    protocol="tcp", service="http",
                    title="Web technologies fingerprinted",
                    source_tool="whatweb", severity=Severity.INFO,
                    description="Technology stack identified on the web endpoint.",
                    evidence=f"{target}: " + ", ".join(sorted(techs)[:40]),
                    remediation="Remove unnecessary version banners to reduce information disclosure.",
                ))
    return findings


@register
class WhatwebRunner(Runner):
    name = "whatweb"
    category = "web"
    binary = "whatweb"
    handles_urls = True
    handles_hosts = False

    def is_available(self) -> tuple[bool, str]:
        path = self.binary_path()
        if not path:
            return False, "binary 'whatweb' not found on PATH"
        # whatweb under some Ruby packagings fails to load; verify it runs.
        try:
            proc = subprocess.run([path, "--version"], capture_output=True,
                                  text=True, timeout=20)
        except (subprocess.TimeoutExpired, OSError) as e:
            return False, f"whatweb failed to execute: {e}"
        if proc.returncode != 0 or "LoadError" in proc.stderr or "cannot load" in proc.stderr:
            return False, "whatweb is installed but its Ruby runtime cannot load it"
        return True, ""

    def run(self, ctx: RunContext) -> RunOutcome:
        argv = ["whatweb", "--no-errors", "-a", "3", "--log-json=-", ctx.target]
        cmd = " ".join(argv)
        try:
            proc = self._exec(argv, ctx.timeout_s)
        except subprocess.TimeoutExpired:
            return RunOutcome([], cmd, "whatweb timed out")
        return RunOutcome(parse_whatweb_json(proc.stdout, ctx.host), cmd)
