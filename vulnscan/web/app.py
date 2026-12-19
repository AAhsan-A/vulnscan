"""Flask application exposing the scanner as a local web dashboard."""
from __future__ import annotations

import os
from pathlib import Path

from flask import Flask, jsonify, request, send_file, send_from_directory

from ..config import Config, ScopeError
from ..intel import compliance
from ..models import Finding
from ..report import charts
from ..runners.base import (all_runner_names, get_runner, load_builtin_runners,
                            BUILTIN_RUNNERS)
from ..storage.db import Store
from .jobs import JobManager

load_builtin_runners()

_STATIC = Path(__file__).resolve().parent / "static"


def create_app(config_path: str | None = None, data_dir: str | None = None) -> Flask:
    app = Flask(__name__, static_folder=None)
    config_path = config_path or os.environ.get("VULNSCAN_CONFIG")
    ddir = Path(data_dir or os.environ.get("VULNSCAN_DATA", Path.home() / ".vulnscan"))
    ddir.mkdir(parents=True, exist_ok=True)
    jm = JobManager(ddir)
    app.config["CONFIG_PATH"] = config_path
    app.config["DATA_DIR"] = ddir

    def _load_cfg() -> Config:
        cfg = Config.load(config_path) if config_path else Config()
        # overlay saved settings (organization / assessor) onto reports
        import json
        try:
            s = json.loads((ddir / "settings.json").read_text())
            cfg.organization = s.get("organization") or cfg.organization
            cfg.assessor = s.get("assessor") or cfg.assessor
            cfg.require_scope = bool(s.get("require_scope", False))
            cfg.connect_timeout = float(s.get("connect_timeout", 4.0) or 4.0)
        except (OSError, ValueError):
            cfg.require_scope = False  # web default: operator-responsibility mode
        return cfg

    # background scheduler for recurring scans
    from .scheduler import Scheduler
    scheduler = Scheduler(jm, jm.db_path, _load_cfg())
    scheduler.start()
    app.config["SCHEDULER"] = scheduler

    # ---- static ----
    @app.get("/")
    def index():
        return send_from_directory(_STATIC, "index.html")

    @app.get("/static/<path:fname>")
    def static_files(fname):
        return send_from_directory(_STATIC, fname)

    # ---- API ----
    @app.get("/healthz")
    def healthz():
        from .. import __version__
        return jsonify({"status": "ok", "version": __version__})

    @app.get("/api/tools")
    def api_tools():
        out = []
        for name in all_runner_names():
            r = get_runner(name)
            ok, why = r.is_available()
            out.append({"name": name, "category": r.category,
                        "available": ok, "detail": why,
                        "builtin": name in BUILTIN_RUNNERS})
        return jsonify(out)

    @app.get("/api/config")
    def api_config():
        cfg = _load_cfg()
        return jsonify({
            "scope": cfg.scope,
            "runners": cfg.runners,
            "assessor": cfg.assessor,
            "organization": cfg.organization,
        })

    @app.get("/api/colors")
    def api_colors():
        return jsonify(charts.SEVERITY_COLORS)

    @app.get("/api/profiles")
    def api_profiles():
        from ..config import PROFILES
        return jsonify(PROFILES)

    @app.post("/api/scan")
    def api_scan():
        body = request.get_json(force=True, silent=True) or {}
        target = (body.get("target") or "").strip()
        if not target:
            return jsonify({"error": "target is required"}), 400
        cfg = _load_cfg()
        if body.get("scope") is not None:
            cfg.scope = [s.strip() for s in body["scope"] if s.strip()]
        if body.get("runners"):
            cfg.runners = body["runners"]
        if body.get("port_profile") in ("common", "full"):
            cfg.port_profile = body["port_profile"]
        ssh = body.get("ssh") or {}
        if ssh.get("username"):
            cfg.ssh_creds = {
                "port": ssh.get("port") or 22,
                "username": ssh.get("username"),
                "password": ssh.get("password"),
                "key_file": ssh.get("key_file"),
            }
        auth = body.get("http_auth") or {}
        if auth.get("cookie") or auth.get("authorization"):
            cfg.http_auth = {"cookie": auth.get("cookie", ""),
                             "authorization": auth.get("authorization", "")}
        if body.get("assessor"):
            cfg.assessor = body["assessor"]
        if body.get("organization"):
            cfg.organization = body["organization"]
        try:
            job = jm.start(target, body.get("title", ""), cfg)
        except ScopeError as e:
            return jsonify({"error": str(e), "kind": "scope"}), 400
        return jsonify({"scan_id": job.id})

    @app.get("/api/scan/<job_id>")
    def api_scan_status(job_id):
        job = jm.get(job_id)
        if not job:
            return jsonify({"error": "no such scan"}), 404
        payload = {
            "id": job.id,
            "target": job.target,
            "title": job.title,
            "state": job.state,
            "error": job.error,
            "tools": [
                {"name": n, **s} for n, s in job.tools.items()
            ],
            "has_html": bool(job.html_path),
            "has_pdf": bool(job.pdf_path),
            "pdf_error": job.pdf_error,
        }
        if job.report is not None:
            rep = job.report
            payload.update({
                "counts": rep.counts(),
                "risk_score": rep.risk_score(),
                "grade": rep.risk_grade(),
                "hosts": rep.hosts(),
                "findings": [f.to_dict() for f in rep.findings],
                "tool_runs": [
                    {"name": t.name, "category": t.category, "ran": t.ran,
                     "finding_count": t.finding_count, "duration_s": t.duration_s,
                     "skipped_reason": t.skipped_reason}
                    for t in rep.tool_runs
                ],
                "compliance": compliance.evaluate(rep.findings),
            })
        return jsonify(payload)

    @app.get("/api/scan/<job_id>/report.pdf")
    def api_report_pdf(job_id):
        job = jm.get(job_id)
        if not job or not job.pdf_path:
            return jsonify({"error": "report not ready"}), 404
        return send_file(job.pdf_path, as_attachment=True,
                         download_name=f"vulnscan_{job_id}.pdf")

    @app.get("/api/scan/<job_id>/report.html")
    def api_report_html(job_id):
        job = jm.get(job_id)
        if not job or not job.html_path:
            return jsonify({"error": "report not ready"}), 404
        return send_file(job.html_path)

    @app.get("/api/scan/<job_id>/findings.json")
    def api_findings_json(job_id):
        job = jm.get(job_id)
        if not job or job.report is None:
            return jsonify({"error": "scan not finished"}), 404
        return jsonify({
            "target": job.report.target,
            "started": job.report.started,
            "risk_score": job.report.risk_score(),
            "grade": job.report.risk_grade(),
            "findings": [f.to_dict() for f in job.report.findings],
        })

    @app.get("/api/scan/<job_id>/findings.csv")
    def api_findings_csv(job_id):
        import csv
        import io
        job = jm.get(job_id)
        if not job or job.report is None:
            return jsonify({"error": "scan not finished"}), 404
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["severity", "title", "host", "port", "service", "source_tool",
                    "cves", "cwe", "owasp", "kev", "cvss", "description", "remediation"])
        for f in job.report.findings:
            w.writerow([f.severity.value, f.title, f.host, f.port or "", f.service or "",
                        f.source_tool, ";".join(f.cves), f.cwe or "", f.owasp or "",
                        "yes" if f.kev else "", f.cvss or "", f.description, f.remediation])
        from flask import Response
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f"attachment; filename=vulnscan_{job_id}.csv"})

    @app.get("/api/dashboard")
    def api_dashboard():
        store = Store(jm.db_path)
        stats = store.dashboard_stats()
        store.close()
        return jsonify(stats)

    @app.get("/api/findings")
    def api_findings():
        store = Store(jm.db_path)
        rows = store.all_findings()
        store.close()
        return jsonify(rows)

    @app.get("/api/findings.csv")
    def api_findings_all_csv():
        import csv
        import io
        store = Store(jm.db_path)
        rows = store.all_findings(limit=100000)
        store.close()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["severity", "title", "host", "location", "source", "cves",
                    "cvss", "kev", "owasp", "target", "scan"])
        for f in rows:
            w.writerow([f["severity"], f["title"], f["host"], f["location"],
                        f["source_tool"], ";".join(f["cves"]), f["cvss"] or "",
                        "yes" if f["kev"] else "", f["owasp"] or "", f["target"], f["scan"]])
        from flask import Response
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=vulnscan_all_findings.csv"})

    @app.get("/api/compliance")
    def api_compliance():
        """Compliance of the most recent scan overall."""
        store = Store(jm.db_path)
        row = store.conn.execute("SELECT id, target FROM runs ORDER BY id DESC LIMIT 1").fetchone()
        if not row:
            store.close()
            return jsonify({"enough": False})
        findings = list(store.findings_for_run(row["id"]).values())
        store.close()
        result = compliance.evaluate(findings)
        result["enough"] = True
        result["target"] = row["target"]
        return jsonify(result)

    @app.get("/api/assets")
    def api_assets():
        store = Store(jm.db_path)
        a = store.assets()
        store.close()
        return jsonify(a)

    @app.delete("/api/history/<int:run_id>")
    def api_delete_run(run_id):
        store = Store(jm.db_path)
        store.delete_run(run_id)
        store.close()
        return jsonify({"deleted": run_id})

    @app.get("/api/settings")
    def api_get_settings():
        import json
        p = ddir / "settings.json"
        try:
            return jsonify(json.loads(p.read_text()))
        except (OSError, ValueError):
            return jsonify({"webhook_url": "", "organization": "",
                            "assessor": "", "alert_on": "new",
                            "enrich_online": False, "require_scope": False,
                            "connect_timeout": 4})

    @app.post("/api/settings")
    def api_set_settings():
        import json
        body = request.get_json(force=True, silent=True) or {}
        data = {
            "webhook_url": (body.get("webhook_url") or "").strip(),
            "organization": (body.get("organization") or "").strip(),
            "assessor": (body.get("assessor") or "").strip(),
            "alert_on": body.get("alert_on") if body.get("alert_on") in ("new", "all") else "new",
            "enrich_online": bool(body.get("enrich_online")),
            "require_scope": bool(body.get("require_scope")),
            "connect_timeout": max(1.0, min(30.0, float(body.get("connect_timeout") or 4))),
        }
        (ddir / "settings.json").write_text(json.dumps(data, indent=2))
        return jsonify({"saved": True})

    @app.post("/api/settings/test-webhook")
    def api_test_webhook():
        import json
        import urllib.request
        body = request.get_json(force=True, silent=True) or {}
        url = (body.get("webhook_url") or "").strip()
        if not url:
            return jsonify({"error": "no webhook url"}), 400
        try:
            payload = json.dumps({"tool": "vulnscan", "event": "test",
                                  "message": "vulnscan webhook test"}).encode()
            req = urllib.request.Request(url, data=payload, method="POST",
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=8)
            return jsonify({"ok": True})
        except Exception as e:  # noqa: BLE001
            return jsonify({"error": str(e)}), 502

    @app.get("/api/schedules")
    def api_schedules():
        store = Store(jm.db_path)
        rows = store.list_schedules()
        store.close()
        return jsonify(rows)

    @app.post("/api/schedules")
    def api_add_schedule():
        import datetime as dt
        body = request.get_json(force=True, silent=True) or {}
        target = (body.get("target") or "").strip()
        if not target:
            return jsonify({"error": "target is required"}), 400
        scope = [s.strip() for s in (body.get("scope") or []) if s.strip()]
        # validate scope now so a bad schedule is rejected at creation
        cfg = _load_cfg()
        cfg.scope = scope or cfg.scope
        try:
            cfg.assert_in_scope(target)
        except ScopeError as e:
            return jsonify({"error": str(e), "kind": "scope"}), 400
        interval = max(1, int(body.get("interval_minutes") or 60))
        runners = body.get("runners") or cfg.runners
        nxt = (dt.datetime.now(dt.timezone.utc)
               + dt.timedelta(minutes=interval)).isoformat(timespec="seconds")
        store = Store(jm.db_path)
        sid = store.add_schedule(target, scope, runners,
                                 body.get("port_profile") or "common",
                                 body.get("title") or "", interval, nxt)
        store.close()
        return jsonify({"id": sid, "next_run": nxt})

    @app.delete("/api/schedules/<int:sid>")
    def api_delete_schedule(sid):
        store = Store(jm.db_path)
        store.delete_schedule(sid)
        store.close()
        return jsonify({"deleted": sid})

    @app.get("/api/compare")
    def api_compare():
        target = request.args.get("target", "")
        store = Store(jm.db_path)
        result = store.compare_target(target)
        store.close()
        return jsonify(result)

    @app.get("/api/targets")
    def api_targets():
        store = Store(jm.db_path)
        rows = store.conn.execute(
            "SELECT target, COUNT(*) n FROM runs GROUP BY target"
            " HAVING n>=2 ORDER BY target").fetchall()
        store.close()
        return jsonify([dict(r) for r in rows])

    @app.get("/api/history")
    def api_history():
        store = Store(jm.db_path)
        rows = store.conn.execute(
            "SELECT id, target, title, started, risk_score, grade,"
            " (SELECT COUNT(*) FROM findings WHERE run_id=runs.id) AS n"
            " FROM runs ORDER BY id DESC LIMIT 25"
        ).fetchall()
        store.close()
        return jsonify([dict(r) for r in rows])

    @app.errorhandler(404)
    def _404(e):
        if request.path.startswith("/api/"):
            return jsonify({"error": "not found"}), 404
        return send_from_directory(_STATIC, "index.html")

    @app.errorhandler(500)
    def _500(e):
        return jsonify({"error": "internal error"}), 500

    return app
