"""Scanner runner framework.

Every scanner is a Runner subclass registered in a central registry. A runner
declares the binary it needs and probes for it at runtime, so a missing tool
produces a clean "skipped" record in the report instead of a crash. This is
what lets the same code be fully functional on a laptop with the whole
toolchain and still run end to end on a box that only has nmap.
"""
from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass, field

from ..models import Finding


@dataclass
class RunContext:
    """Information passed to each runner for a single target."""

    target: str          # raw target as given (may be URL or host[:port])
    host: str            # bare host / IP
    is_url: bool
    timeout_s: int = 600
    extra: dict = field(default_factory=dict)


@dataclass
class RunOutcome:
    findings: list[Finding]
    command: str = ""
    error: str = ""


class Runner:
    name: str = "base"
    category: str = "generic"
    binary: str | None = None          # external binary required, if any
    handles_urls: bool = True          # does this runner accept web targets
    handles_hosts: bool = True         # does this runner accept bare hosts

    # -- availability -----------------------------------------------------

    def binary_path(self) -> str | None:
        if self.binary is None:
            return None
        return shutil.which(self.binary)

    def is_available(self) -> tuple[bool, str]:
        """Return (available, reason-if-not). Override for extra probing."""
        if self.binary is None:
            return True, ""
        path = self.binary_path()
        if not path:
            return False, f"binary '{self.binary}' not found on PATH"
        return True, ""

    def applies_to(self, ctx: RunContext) -> tuple[bool, str]:
        if ctx.is_url and not self.handles_urls:
            return False, "target is a URL; runner handles host-level scans only"
        if not ctx.is_url and not self.handles_hosts:
            return False, "target is a bare host; runner needs a web URL"
        return True, ""

    # -- execution --------------------------------------------------------

    def run(self, ctx: RunContext) -> RunOutcome:  # pragma: no cover - abstract
        raise NotImplementedError

    def _exec(self, argv: list[str], timeout_s: int,
              input_text: str | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            input=input_text,
        )


# the pure-Python scanners that require no external tool and always run
BUILTIN_RUNNERS = {"portscan", "tlscheck", "webcheck", "webdiscover",
                   "webactive", "ftpcheck", "smtpcheck", "dnscheck", "sshaudit"}

_REGISTRY: dict[str, type[Runner]] = {}


def register(cls: type[Runner]) -> type[Runner]:
    _REGISTRY[cls.name] = cls
    return cls


def get_runner(name: str) -> Runner | None:
    cls = _REGISTRY.get(name)
    return cls() if cls else None


def all_runner_names() -> list[str]:
    return sorted(_REGISTRY)


def load_builtin_runners() -> None:
    """Import side-effect modules so their @register decorators fire."""
    # pure-Python built-ins first, then the optional external tools
    from . import (pyports, pytls, pyweb, webdiscover, webactive,  # noqa: F401
                   sshaudit, ftpcheck, smtpcheck, dnscheck)
    from . import nmap, sslscan, testssl, nikto, whatweb, nuclei  # noqa: F401


_elapsed = time.perf_counter
