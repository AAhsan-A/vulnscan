"""Scan orchestration.

Resolves which runners apply to a target, enforces scope, executes the
applicable runners concurrently with per-tool timeouts, then normalizes,
scores and deduplicates the combined findings into a single ScanReport.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

from .config import Config
from .intel.signatures import match_findings
from .models import Finding, ScanReport, ToolRun
from .normalize import dedup, severity
from .runners.base import (
    RunContext, get_runner, load_builtin_runners,
)

load_builtin_runners()


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def _make_context(target: str, cfg: Config) -> RunContext:
    is_url = "://" in target
    if is_url:
        parsed = urlparse(target)
        host = parsed.hostname or target
        # Probe 443 for TLS regardless of the web scheme/port, so an http URL
        # does not cause the TLS runners to scan a non-TLS port.
        tls_port = (parsed.port or 443) if parsed.scheme == "https" else 443
    else:
        host = target.split(":")[0] if target.count(":") == 1 else target
        tls_port = 443
    return RunContext(
        target=target,
        host=host,
        is_url=is_url,
        timeout_s=cfg.timeout_s,
        extra={"nmap_args": cfg.nmap_args, "tls_port": tls_port,
               "port_profile": cfg.port_profile, "ssh_creds": cfg.ssh_creds,
               "http_auth": cfg.http_auth,
               # generous enough not to misread a slow/high-latency link as
               # "unreachable"; the operator can still be on a blocked network
               "connect_timeout": float(cfg.connect_timeout)},
    )


def _host_aliases(host: str) -> set[str]:
    """Names and addresses that refer to the same host, so findings from
    different tools (one using the IP, another the reverse-DNS name) merge."""
    aliases = {host}
    try:
        ip = socket.gethostbyname(host)
        aliases.add(ip)
    except OSError:
        pass
    try:
        name, aliaslist, addrs = socket.gethostbyaddr(host)
        aliases.add(name)
        aliases.update(aliaslist)
        aliases.update(addrs)
    except OSError:
        pass
    return aliases


def _canonicalize_hosts(findings: list[Finding], target_host: str) -> None:
    aliases = _host_aliases(target_host)
    for f in findings:
        if f.host in aliases:
            f.host = target_host


def expand_targets(target: str, cfg: Config) -> list[str]:
    """Expand a CIDR target to its host addresses. Non-network targets (hosts,
    URLs, single IPs) are returned unchanged as a one-element list."""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return [target]
    if net.num_addresses <= 1:
        return [target]
    hosts = [str(ip) for ip in net.hosts()]
    cap = max(1, cfg.max_hosts)
    return hosts[:cap]


def _scan_one_host(target: str, cfg: Config, progress=None
                   ) -> tuple[list[Finding], list[ToolRun]]:
    ctx = _make_context(target, cfg)
    planned: list = []
    tool_runs: list[ToolRun] = []

    for name in cfg.runners:
        runner = get_runner(name)
        if runner is None:
            tool_runs.append(ToolRun(name, "unknown", False, False,
                                     "no such runner registered"))
            continue
        available, why = runner.is_available()
        if not available:
            tool_runs.append(ToolRun(name, runner.category, False, False, why))
            continue
        applies, reason = runner.applies_to(ctx)
        if not applies:
            tool_runs.append(ToolRun(name, runner.category, True, False, reason))
            continue
        planned.append(runner)

    findings: list[Finding] = []

    def _execute(runner):
        t0 = time.perf_counter()
        outcome = runner.run(ctx)
        return runner, outcome, time.perf_counter() - t0

    if planned:
        with ThreadPoolExecutor(max_workers=max(1, cfg.max_parallel)) as pool:
            futures = {pool.submit(_execute, r): r for r in planned}
            for fut in as_completed(futures):
                runner, outcome, elapsed = fut.result()
                tool_runs.append(ToolRun(
                    name=runner.name, category=runner.category,
                    available=True, ran=not outcome.error,
                    skipped_reason=outcome.error, duration_s=round(elapsed, 1),
                    finding_count=len(outcome.findings), command=outcome.command,
                ))
                findings.extend(outcome.findings)
                if progress:
                    progress(runner.name, len(outcome.findings), outcome.error)

    _canonicalize_hosts(findings, ctx.host)
    return findings, tool_runs


def _merge_tool_runs(acc: dict[str, ToolRun], runs: list[ToolRun]) -> None:
    for tr in runs:
        a = acc.get(tr.name)
        if a is None:
            acc[tr.name] = ToolRun(tr.name, tr.category, tr.available, tr.ran,
                                   tr.skipped_reason, tr.duration_s,
                                   tr.finding_count, tr.command)
        else:
            a.ran = a.ran or tr.ran
            a.finding_count += tr.finding_count
            a.duration_s = round(a.duration_s + tr.duration_s, 1)
            if not a.ran and tr.skipped_reason:
                a.skipped_reason = tr.skipped_reason


def run_scan(target: str, cfg: Config, title: str | None = None,
             progress=None, enrich=None) -> ScanReport:
    """Scan a host, URL or CIDR. A CIDR is expanded to its hosts and the
    results are aggregated into one multi-host report. `enrich`, when given, is
    a callable applied to the findings before scoring (used for online CVE
    enrichment)."""
    cfg.assert_in_scope(target)   # refuses out-of-scope targets before any packet

    started = _now()
    hosts = expand_targets(target, cfg)
    multi = len(hosts) > 1

    all_findings: list[Finding] = []
    agg: dict[str, ToolRun] = {}

    for host_target in hosts:
        f, runs = _scan_one_host(host_target, cfg, progress if not multi else None)
        all_findings.extend(f)
        _merge_tool_runs(agg, runs)
        if multi and progress:
            for name, a in agg.items():
                progress(name, a.finding_count, "" if a.ran else a.skipped_reason)

    # version-to-CVE signature matching on the collected banners
    all_findings.extend(match_findings(all_findings))

    # optional online CVE enrichment (fills missing CVSS) before scoring
    if enrich is not None:
        try:
            enrich(all_findings)
        except Exception:  # noqa: BLE001 - enrichment is best effort
            pass

    severity.score_findings(all_findings)
    merged = dedup.sort_findings(dedup.dedup(all_findings))
    tool_runs = sorted(agg.values(), key=lambda t: (t.category, t.name))

    default_title = (f"Network Assessment: {target}" if multi
                     else f"Security Assessment: {target}")
    return ScanReport(
        target=target,
        title=title or default_title,
        started=started,
        finished=_now(),
        assessor=cfg.assessor,
        organization=cfg.organization,
        findings=merged,
        tool_runs=tool_runs,
        scope=list(cfg.scope),
    )
