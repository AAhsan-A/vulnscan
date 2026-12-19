"""In-memory scan job manager.

Each scan runs in its own thread so the HTTP request that starts it returns at
once and the browser can poll for progress. This is a single-user local tool,
so an in-process registry is sufficient and avoids any external broker.
"""
from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from ..config import Config, ScopeError
from ..engine import run_scan
from ..report import render
from ..storage.db import Store


@dataclass
class Job:
    id: str
    target: str
    title: str
    state: str = "queued"          # queued | running | done | error
    error: str = ""
    started_at: float = field(default_factory=time.time)
    tools: dict = field(default_factory=dict)   # name -> status dict
    report = None                               # ScanReport once finished
    pdf_path: str = ""
    html_path: str = ""
    pdf_error: str = ""


_NONFATAL = ("no ", "not reachable", "not found on path", "not installed",
             "no ssh cred", "not a domain", "produced no output", "no tls",
             "no reachable", "no service", "no output", "unreachable")


def _state_for(err: str) -> str:
    """A runner with nothing to scan (no such service, host unreachable, tool
    absent) is reported as a neutral skip, not an error. Genuine failures
    (timeouts, exceptions) remain errors."""
    if not err:
        return "done"
    low = err.lower()
    return "skipped" if any(k in low for k in _NONFATAL) else "error"


class JobManager:
    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        self.runs_dir = data_dir / "runs"
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = str(data_dir / "vulnscan.db")
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def get(self, job_id: str) -> Job | None:
        with self._lock:
            return self._jobs.get(job_id)

    def start(self, target: str, title: str, cfg: Config) -> Job:
        # Validate scope up front so the browser gets an immediate, clear error.
        cfg.assert_in_scope(target)
        job = Job(id=uuid.uuid4().hex[:12], target=target,
                  title=title or f"Security Assessment: {target}")
        # pre-seed planned tools so the UI can show them immediately
        for name in cfg.runners:
            job.tools[name] = {"state": "pending", "findings": 0, "detail": ""}
        with self._lock:
            self._jobs[job.id] = job
        t = threading.Thread(target=self._run, args=(job, cfg), daemon=True)
        t.start()
        return job

    def _settings(self) -> dict:
        import json
        p = self.data_dir / "settings.json"
        try:
            return json.loads(p.read_text())
        except (OSError, ValueError):
            return {}

    def _maybe_alert(self, report, diff: dict) -> None:
        """POST a JSON summary to a configured webhook when a scan has new
        findings (or on every scan if alert mode is 'all'). Best effort."""
        import json
        import urllib.request
        s = self._settings()
        url = (s.get("webhook_url") or "").strip()
        if not url:
            return
        mode = s.get("alert_on", "new")
        # when there is no previous scan, there are no "new" findings to diff
        new_findings = diff.get("new", []) if diff.get("enough") else []
        if mode == "new" and not new_findings:
            return
        counts = report.counts()
        payload = {
            "tool": "vulnscan",
            "target": report.target,
            "risk_score": report.risk_score(),
            "grade": report.risk_grade(),
            "total_findings": len(report.findings),
            "severity": counts,
            "new_findings": [
                {"severity": f.get("severity"), "title": f.get("title"),
                 "location": f.get("location")}
                for f in new_findings
            ],
            "finished": report.finished,
        }
        try:
            data = json.dumps(payload).encode()
            req = urllib.request.Request(url, data=data, method="POST",
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=8)
        except Exception:  # noqa: BLE001 - alerts are best effort
            pass

    def _run(self, job: Job, cfg: Config) -> None:
        job.state = "running"

        def progress(name, count, error):
            job.tools[name] = {
                "state": _state_for(error),
                "findings": count,
                "detail": error or "",
            }

        # optional online CVE enrichment when enabled in settings
        enrich = None
        if self._settings().get("enrich_online"):
            from ..intel import nvd
            cache = self.data_dir / "nvd_cache.json"
            enrich = lambda fs: nvd.apply_to_findings(fs, cache)  # noqa: E731

        try:
            report = run_scan(job.target, cfg, title=job.title,
                              progress=progress, enrich=enrich)
            # reflect skipped tools that never reached the progress callback
            for tr in report.tool_runs:
                cur = job.tools.get(tr.name, {})
                if cur.get("state") in (None, "pending"):
                    job.tools[tr.name] = {
                        "state": "done" if tr.ran else "skipped",
                        "findings": tr.finding_count,
                        "detail": tr.skipped_reason,
                    }
            # render reports: HTML always works; PDF is best-effort because
            # WeasyPrint needs native libraries that may be absent (Windows).
            run_dir = self.runs_dir / job.id
            run_dir.mkdir(parents=True, exist_ok=True)
            html = run_dir / "report.html"
            render.write_html(report, html)
            job.html_path = str(html)
            try:
                pdf = run_dir / "report.pdf"
                render.render_pdf(report, pdf)
                job.pdf_path = str(pdf)
            except Exception as e:  # noqa: BLE001 - PDF is optional
                job.pdf_error = str(e)
            job.report = report
            # persist to history
            store = Store(self.db_path)
            store.save(report)
            diff = store.compare_target(report.target)
            store.close()
            self._maybe_alert(report, diff)
            job.state = "done"
        except ScopeError as e:
            job.state = "error"
            job.error = str(e)
        except Exception as e:  # noqa: BLE001 - surface any runner/render failure
            job.state = "error"
            job.error = f"{type(e).__name__}: {e}"
