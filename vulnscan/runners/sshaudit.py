"""Authenticated SSH host audit (credentialed scanning).

This is the first credentialed check: given SSH credentials it logs into the
host and inspects it from the inside, the way Nessus credentialed scans do.
All commands are read-only. It runs only when credentials are supplied for the
scan, and the credentials are never written to the history database.
"""
from __future__ import annotations

from ..models import Finding, Severity
from .base import Runner, RunContext, RunOutcome, register

try:
    import paramiko
    _HAVE_PARAMIKO = True
except Exception:  # noqa: BLE001
    _HAVE_PARAMIKO = False


@register
class SshAuditRunner(Runner):
    name = "sshaudit"
    category = "auth"
    binary = None
    handles_urls = True
    handles_hosts = True

    def is_available(self) -> tuple[bool, str]:
        if not _HAVE_PARAMIKO:
            return False, "python package 'paramiko' is not installed (pip install paramiko)"
        return True, ""

    def applies_to(self, ctx: RunContext) -> tuple[bool, str]:
        creds = ctx.extra.get("ssh_creds")
        if not creds or not creds.get("username"):
            return False, "no SSH credentials provided for authenticated scan"
        return True, ""

    def run(self, ctx: RunContext) -> RunOutcome:
        creds = ctx.extra.get("ssh_creds") or {}
        host = ctx.host
        port = int(creds.get("port") or 22)
        user = creds.get("username")
        password = creds.get("password") or None
        key_file = creds.get("key_file") or None
        findings: list[Finding] = []

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(host, port=port, username=user, password=password,
                           key_filename=key_file, timeout=ctx.extra.get("connect_timeout", 8.0),
                           allow_agent=False, look_for_keys=bool(key_file))
        except Exception as e:  # noqa: BLE001
            return RunOutcome([], f"ssh {user}@{host}:{port}",
                              f"SSH authentication failed: {type(e).__name__}: {e}")

        def run_cmd(cmd: str) -> str:
            try:
                _in, out, _err = client.exec_command(cmd, timeout=12)
                return out.read().decode("utf-8", "replace").strip()
            except Exception:  # noqa: BLE001
                return ""

        def add(title, sev, desc, evidence, remediation):
            findings.append(Finding(
                host=host, port=port, protocol="tcp", service="ssh",
                title=title, source_tool="sshaudit", severity=sev,
                description=desc, evidence=evidence[:400], remediation=remediation))

        # Operating system and kernel
        os_release = run_cmd("cat /etc/os-release 2>/dev/null | grep -E '^PRETTY_NAME' | cut -d= -f2 | tr -d '\"'")
        kernel = run_cmd("uname -r")
        if os_release or kernel:
            add("Host operating system identified", Severity.INFO,
                "Operating system and kernel identified through authenticated access.",
                f"OS: {os_release or 'unknown'}  Kernel: {kernel or 'unknown'}",
                "Ensure the operating system is a supported, patched release.")

        # Password authentication is in use (we connected with one, or sshd allows it)
        if password:
            add("SSH password authentication in use", Severity.LOW,
                "The host accepts SSH password authentication, which is weaker than key-based authentication and exposed to brute force.",
                "Authenticated to SSH using a password.",
                "Disable password authentication in sshd_config and use SSH keys.")

        # Effective sshd settings
        sshd = run_cmd("sudo -n sshd -T 2>/dev/null || sshd -T 2>/dev/null || grep -vE '^#|^$' /etc/ssh/sshd_config 2>/dev/null")
        low = sshd.lower()
        if "permitrootlogin yes" in low:
            add("SSH permits direct root login", Severity.HIGH,
                "The SSH service allows logging in directly as root, which removes accountability and increases risk.",
                "PermitRootLogin yes", "Set 'PermitRootLogin no' (or 'prohibit-password') in sshd_config.")

        # Privilege of the account
        whoami = run_cmd("id -un"); idline = run_cmd("id")
        sudo = run_cmd("sudo -n true 2>/dev/null && echo yes || echo no")
        if whoami == "root":
            add("Scan account has root privileges", Severity.INFO,
                "The credentials used for the scan are root.", f"id: {idline}",
                "Use a least-privilege account for routine authenticated scans.")
        elif sudo == "yes":
            add("Scan account has passwordless sudo", Severity.MEDIUM,
                "The account can escalate to root without a password, which is a lateral-movement risk if the account is compromised.",
                f"id: {idline}", "Require a password for sudo or restrict sudo rights.")

        # Pending package updates (best effort)
        pending = run_cmd("apt-get -s upgrade 2>/dev/null | grep -c '^Inst' || echo 0")
        try:
            npend = int(pending.split()[-1]) if pending else 0
        except (ValueError, IndexError):
            npend = 0
        if npend > 0:
            sev = Severity.HIGH if npend > 50 else Severity.MEDIUM
            add(f"{npend} pending package updates", sev,
                f"The host has {npend} package updates available, some of which may be security fixes.",
                f"apt-get -s upgrade reports {npend} packages to install.",
                "Apply outstanding updates and establish a patch cadence.")

        # World-writable files in system config
        ww = run_cmd("find /etc -xdev -type f -perm -0002 2>/dev/null | head -5")
        if ww:
            add("World-writable files in /etc", Severity.MEDIUM,
                "Files under /etc are world-writable, which can allow privilege escalation or tampering.",
                ww, "Remove world-write permissions from these files (chmod o-w).")

        client.close()
        return RunOutcome(findings, f"ssh {user}@{host}:{port} (authenticated audit)")
