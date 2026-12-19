"""vulnscan command line interface of the code"""
from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from .config import Config, ScopeError, SAMPLE_CONFIG
from .engine import run_scan
from .report import render
from .runners.base import all_runner_names, get_runner, load_builtin_runners
from .storage.db import Store

load_builtin_runners()
app = typer.Typer(add_completion=False, help="Multi-tool vulnerability scan orchestrator with reporting.")
console = Console()

SEV_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow",
             "low": "cyan", "info": "dim"}


def _load_cfg(config: str | None, scope: str | None) -> Config:
    cfg = Config.load(config) if config else Config()
    if scope:
        cfg.scope = [s.strip() for s in scope.split(",") if s.strip()]
    return cfg


def _print_summary(report) -> None:
    counts = report.counts()
    table = Table(title=f"{report.target}  ·  risk {report.risk_score()}/100  (grade {report.risk_grade()})")
    table.add_column("Severity")
    table.add_column("Count", justify="right")
    for sev in ("critical", "high", "medium", "low", "info"):
        if counts[sev]:
            table.add_row(f"[{SEV_STYLE[sev]}]{sev}[/]", str(counts[sev]))
    if report.findings:
        console.print(table)
    else:
        console.print("[green]No findings within scope.[/]")


@app.command()
def init(path: str = typer.Option("vulnscan.yml", help="Where to write the sample config.")):
    """Write a sample engagement config with an empty scope allow-list."""
    p = Path(path)
    if p.exists():
        console.print(f"[yellow]{p} already exists; not overwriting.[/]")
        raise typer.Exit(1)
    p.write_text(SAMPLE_CONFIG)
    console.print(f"[green]Wrote {p}.[/] Edit the scope list before scanning.")


@app.command("list-tools")
def list_tools():
    """Show which scanner integrations are available in this environment."""
    table = Table(title="Scanner runners")
    table.add_column("Tool"); table.add_column("Category")
    table.add_column("Available"); table.add_column("Detail")
    for name in all_runner_names():
        r = get_runner(name)
        ok, why = r.is_available()
        mark = "[green]yes[/]" if ok else "[red]no[/]"
        table.add_row(name, r.category, mark, "" if ok else why)
    console.print(table)


@app.command()
def scan(
    target: str = typer.Argument(..., help="Host, IP, host:port or URL to scan."),
    out: str = typer.Option("report.pdf", help="Output path (.pdf or .html)."),
    title: str = typer.Option(None, help="Report title."),
    config: str = typer.Option(None, help="Path to a vulnscan.yml config."),
    scope: str = typer.Option(None, help="Comma-separated scope allow-list (overrides config)."),
    db: str = typer.Option("vulnscan.db", help="SQLite history database."),
    html: bool = typer.Option(False, "--html", help="Also write an HTML report beside the PDF."),
):
    """Run every available scanner against TARGET and write a report."""
    cfg = _load_cfg(config, scope)
    try:
        def _progress(name, n, err):
            status = f"[red]{err}[/]" if err else f"[green]{n} findings[/]"
            console.print(f"  {name:<9} {status}")
        console.print(f"[bold]Scanning[/] {target} ...")
        report = run_scan(target, cfg, title=title, progress=_progress)
    except ScopeError as e:
        console.print(f"[bold red]Refused:[/] {e}")
        raise typer.Exit(2)

    _print_summary(report)

    outp = Path(out)
    if outp.suffix.lower() == ".html":
        render.write_html(report, outp)
    else:
        render.render_pdf(report, outp)
        if html:
            render.write_html(report, outp.with_suffix(".html"))
    console.print(f"[green]Report written:[/] {outp}")

    store = Store(db)
    run_id = store.save(report)
    store.close()
    console.print(f"Saved as scan #{run_id} for history and diffing.")


@app.command()
def diff(
    target: str = typer.Argument(...),
    config: str = typer.Option(None),
    scope: str = typer.Option(None),
    db: str = typer.Option("vulnscan.db"),
):
    """Re-scan TARGET and report what changed since the last stored scan."""
    cfg = _load_cfg(config, scope)
    try:
        console.print(f"[bold]Re-scanning[/] {target} ...")
        report = run_scan(target, cfg)
    except ScopeError as e:
        console.print(f"[bold red]Refused:[/] {e}")
        raise typer.Exit(2)

    store = Store(db)
    result = store.diff(target, report)
    store.save(report)
    store.close()

    if result["previous_run"] is None:
        console.print("[yellow]No previous scan on record; stored this one as the baseline.[/]")
        return
    new, resolved = result["new"], result["resolved"]
    if not new and not resolved:
        console.print("[green]No change since the last scan.[/]")
    for f in new:
        console.print(f"  [green]+[/] ({f.severity.value}) {f.title}  [{f.location}]")
    for f in resolved:
        console.print(f"  [red]-[/] ({f.severity.value}) {f.title}  [{f.location}]")
    console.print(f"{len(new)} new, {len(resolved)} resolved.")


@app.command()
def history(target: str = typer.Argument(...), db: str = typer.Option("vulnscan.db")):
    """List past scans of TARGET."""
    store = Store(db)
    rows = store.history(target)
    store.close()
    if not rows:
        console.print("No scans on record for that target.")
        return
    table = Table(title=f"Scan history: {target}")
    table.add_column("#"); table.add_column("When"); table.add_column("Findings")
    table.add_column("Risk"); table.add_column("Grade")
    for r in rows:
        table.add_row(str(r["id"]), r["started"], str(r["n"]),
                      str(r["risk_score"]), r["grade"])
    console.print(table)


@app.command("update-kev")
def update_kev(
    out: str = typer.Option(None, help="Where to write the KEV cache (default: packaged data).")
):
    """Fetch the live CISA KEV catalog (needs network access)."""
    import urllib.request
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    dest = Path(out) if out else Path(__file__).resolve().parent / "data" / "kev_sample.json"
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:
            data = json.loads(resp.read().decode())
    except Exception as e:  # noqa: BLE001
        console.print(f"[red]Could not fetch KEV feed:[/] {e}")
        raise typer.Exit(1)
    cves = [v["cveID"] for v in data.get("vulnerabilities", []) if v.get("cveID")]
    dest.write_text(json.dumps({"_source": url, "cves": cves}, indent=2))
    console.print(f"[green]Wrote {len(cves)} KEV entries to {dest}.[/]")


@app.command()
def version():
    """Print the installed vulnscan version."""
    from . import __version__
    console.print(f"vulnscan {__version__}")


def main():
    app()


if __name__ == "__main__":
    main()
