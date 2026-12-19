"""Render a ScanReport to a styled HTML file and/or PDF."""
from __future__ import annotations

import datetime as dt
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..models import ScanReport, Severity
from . import charts

_TEMPLATES = Path(__file__).resolve().parent / "templates"


def _summary_text(report: ScanReport) -> str:
    counts = report.counts()
    n = len(report.findings)
    if n == 0:
        return (
            "No vulnerabilities were identified on the target within the "
            "authorized scope during this assessment. The target either exposes "
            "no reachable services or those present are configured in line with "
            "current security expectations."
        )
    hosts = report.hosts()
    kev = sum(1 for f in report.findings if f.kev)
    parts = [
        f"This assessment of {report.target} identified {n} finding"
        f"{'s' if n != 1 else ''} across {len(hosts)} host"
        f"{'s' if len(hosts) != 1 else ''}."
    ]
    sev_bits = []
    for sev in ("critical", "high", "medium"):
        if counts[sev]:
            sev_bits.append(f"{counts[sev]} {sev}")
    if sev_bits:
        parts.append("The most significant are " + ", ".join(sev_bits) + ".")
    if kev:
        parts.append(
            f"{kev} finding{'s' if kev != 1 else ''} match the CISA Known "
            f"Exploited Vulnerabilities catalog and should be prioritized for "
            f"immediate remediation."
        )
    if counts["critical"] or counts["high"]:
        parts.append(
            "Critical and high severity items represent the clearest path to "
            "compromise and are recommended for remediation first."
        )
    else:
        parts.append(
            "No critical or high severity issues were found; remaining items "
            "are hardening opportunities rather than direct exposures."
        )
    parts.append(f"The overall risk posture is graded {report.risk_grade()} "
                 f"({report.risk_score()}/100).")
    return " ".join(parts)


def build_context(report: ScanReport) -> dict:
    counts = report.counts()
    grouped = {s.value: [] for s in Severity}
    for f in report.findings:
        grouped[f.severity.value].append(f)

    host_counts: dict[str, dict[str, int]] = {}
    for f in report.findings:
        host_counts.setdefault(f.host, {s.value: 0 for s in Severity})
        host_counts[f.host][f.severity.value] += 1

    # CVE rollup for the vulnerabilities table
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    cve_map: dict[str, dict] = {}
    owasp_counts: dict[str, int] = {}
    for f in report.findings:
        if f.owasp:
            owasp_counts[f.owasp] = owasp_counts.get(f.owasp, 0) + 1
        for cv in f.cves:
            e = cve_map.setdefault(cv, {"cve": cv, "severity": f.severity.value,
                                        "cvss": f.cvss, "kev": f.kev,
                                        "hosts": set(), "title": f.title})
            e["hosts"].add(f.host)
            e["kev"] = e["kev"] or f.kev
            if (f.cvss or 0) > (e["cvss"] or 0):
                e["cvss"] = f.cvss
            if rank.get(f.severity.value, 0) > rank.get(e["severity"], 0):
                e["severity"] = f.severity.value
                e["title"] = f.title
    cve_rows = sorted(cve_map.values(),
                      key=lambda x: (-rank.get(x["severity"], 0), -(x["cvss"] or 0)))
    for e in cve_rows:
        e["hosts"] = ", ".join(sorted(e["hosts"]))
    owasp_rows = sorted(owasp_counts.items(), key=lambda x: -x[1])

    ran = [t for t in report.tool_runs if t.ran]
    total_tools = len(report.tool_runs)
    cover_sub = (
        f"{len(ran)} of {total_tools} scanners executed  ·  "
        f"{len(report.findings)} finding{'s' if len(report.findings) != 1 else ''}  ·  "
        f"{len(report.hosts())} host{'s' if len(report.hosts()) != 1 else ''}"
    )

    return {
        "report": report,
        "counts": counts,
        "grouped": grouped,
        "colors": charts.SEVERITY_COLORS,
        "donut_svg": charts.donut(counts),
        "ring_svg": charts.risk_ring(report.risk_score(), report.risk_grade()),
        "host_bars_svg": charts.host_bars(host_counts) if len(host_counts) > 1 else "",
        "summary_text": _summary_text(report),
        "cve_rows": cve_rows,
        "owasp_rows": owasp_rows,
        "cover_sub": cover_sub,
        "started_fmt": _fmt_ts(report.started),
        "finished_fmt": _fmt_ts(report.finished),
        "generated": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    }


def _fmt_ts(iso: str) -> str:
    try:
        d = dt.datetime.fromisoformat(iso)
        return d.strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, TypeError):
        return iso


def render_html(report: ScanReport) -> str:
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    tmpl = env.get_template("report.html.j2")
    return tmpl.render(**build_context(report))


class PdfUnavailable(RuntimeError):
    """Raised when WeasyPrint or its native libraries are not usable."""


def pdf_supported() -> tuple[bool, str]:
    """Report whether PDF rendering will work in this environment.

    WeasyPrint needs native GTK/Pango libraries that are often absent on
    Windows. This lets the caller fall back to HTML instead of crashing.
    """
    try:
        import weasyprint  # noqa: F401
        return True, ""
    except OSError as e:
        return False, str(e)
    except Exception as e:  # noqa: BLE001
        return False, f"{type(e).__name__}: {e}"


def render_pdf(report: ScanReport, out_path: str | Path) -> Path:
    try:
        from weasyprint import HTML  # imported lazily; heavy native dependency
    except OSError as e:
        raise PdfUnavailable(str(e)) from e
    html = render_html(report)
    out = Path(out_path)
    HTML(string=html).write_pdf(str(out))
    return out


def write_html(report: ScanReport, out_path: str | Path) -> Path:
    out = Path(out_path)
    out.write_text(render_html(report), encoding="utf-8")
    return out
