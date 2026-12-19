"""SQLite persistence for scan history and diffing."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from ..models import Finding, ScanReport

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    target     TEXT NOT NULL,
    title      TEXT,
    started    TEXT,
    finished   TEXT,
    risk_score INTEGER,
    grade      TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    run_id     INTEGER NOT NULL,
    finding_id TEXT NOT NULL,
    severity   TEXT,
    host       TEXT,
    port       INTEGER,
    title      TEXT,
    payload    TEXT,
    FOREIGN KEY (run_id) REFERENCES runs(id)
);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
CREATE TABLE IF NOT EXISTS schedules (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    target           TEXT NOT NULL,
    scope            TEXT,
    runners          TEXT,
    port_profile     TEXT,
    title            TEXT,
    interval_minutes INTEGER,
    next_run         TEXT,
    last_run         TEXT,
    enabled          INTEGER DEFAULT 1
);
"""


class Store:
    def __init__(self, path: str | Path = "vulnscan.db"):
        self.path = str(path)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    def save(self, report: ScanReport) -> int:
        cur = self.conn.cursor()
        cur.execute(
            "INSERT INTO runs (target, title, started, finished, risk_score, grade)"
            " VALUES (?,?,?,?,?,?)",
            (report.target, report.title, report.started, report.finished,
             report.risk_score(), report.risk_grade()),
        )
        run_id = cur.lastrowid
        cur.executemany(
            "INSERT INTO findings (run_id, finding_id, severity, host, port, title, payload)"
            " VALUES (?,?,?,?,?,?,?)",
            [(run_id, f.finding_id, f.severity.value, f.host, f.port, f.title,
              json.dumps(f.to_dict())) for f in report.findings],
        )
        self.conn.commit()
        return run_id

    def last_run_id(self, target: str, before: int | None = None) -> int | None:
        q = "SELECT id FROM runs WHERE target=?"
        args: list = [target]
        if before is not None:
            q += " AND id<?"
            args.append(before)
        q += " ORDER BY id DESC LIMIT 1"
        row = self.conn.execute(q, args).fetchone()
        return row["id"] if row else None

    def findings_for_run(self, run_id: int) -> dict[str, Finding]:
        rows = self.conn.execute(
            "SELECT payload FROM findings WHERE run_id=?", (run_id,)
        ).fetchall()
        out: dict[str, Finding] = {}
        for r in rows:
            f = Finding.from_dict(json.loads(r["payload"]))
            out[f.finding_id] = f
        return out

    def history(self, target: str) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT id, started, risk_score, grade,"
            " (SELECT COUNT(*) FROM findings WHERE run_id=runs.id) AS n"
            " FROM runs WHERE target=? ORDER BY id DESC", (target,)
        ).fetchall()

    def diff(self, target: str, current: ScanReport) -> dict:
        """Compare a fresh report to the most recent stored run for target."""
        prev_id = self.last_run_id(target)
        prev = self.findings_for_run(prev_id) if prev_id else {}
        cur = {f.finding_id: f for f in current.findings}
        new = [f for fid, f in cur.items() if fid not in prev]
        resolved = [f for fid, f in prev.items() if fid not in cur]
        unchanged = [f for fid, f in cur.items() if fid in prev]
        return {
            "previous_run": prev_id,
            "new": new,
            "resolved": resolved,
            "unchanged": unchanged,
        }

    def dashboard_stats(self) -> dict:
        """Aggregate statistics across all stored scans for the overview."""
        c = self.conn
        scans = c.execute("SELECT COUNT(*) n FROM runs").fetchone()["n"]
        sev_rows = c.execute(
            "SELECT severity, COUNT(*) n FROM findings GROUP BY severity").fetchall()
        severity = {r["severity"]: r["n"] for r in sev_rows}
        for s in ("critical", "high", "medium", "low", "info"):
            severity.setdefault(s, 0)
        total_findings = sum(severity.values())

        trend = [dict(r) for r in c.execute(
            "SELECT id, started, risk_score, grade, target,"
            " (SELECT COUNT(*) FROM findings WHERE run_id=runs.id) n"
            " FROM runs ORDER BY id DESC LIMIT 20").fetchall()][::-1]

        top_hosts = [dict(r) for r in c.execute(
            "SELECT host, COUNT(*) n FROM findings GROUP BY host"
            " ORDER BY n DESC LIMIT 8").fetchall()]

        # top finding titles with their worst severity
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        title_map: dict[str, dict] = {}
        for r in c.execute("SELECT title, severity FROM findings").fetchall():
            t = title_map.setdefault(r["title"], {"title": r["title"], "n": 0, "severity": "info"})
            t["n"] += 1
            if rank.get(r["severity"], 0) > rank.get(t["severity"], 0):
                t["severity"] = r["severity"]
        top_findings = sorted(title_map.values(), key=lambda x: -x["n"])[:10]

        # KEV, CVE and source breakdown require reading the stored payloads
        kev = 0
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        cve_map: dict[str, dict] = {}
        by_source: dict[str, int] = {}
        by_owasp: dict[str, int] = {}
        for r in c.execute("SELECT payload FROM findings").fetchall():
            try:
                d = json.loads(r["payload"])
            except (json.JSONDecodeError, TypeError):
                continue
            if d.get("kev"):
                kev += 1
            if d.get("owasp"):
                by_owasp[d["owasp"]] = by_owasp.get(d["owasp"], 0) + 1
            src = d.get("source_tool", "unknown")
            by_source[src] = by_source.get(src, 0) + 1
            sev = d.get("severity", "info")
            for cv in d.get("cves", []):
                e = cve_map.setdefault(cv, {"cve": cv, "n": 0, "severity": "info",
                                            "kev": False})
                e["n"] += 1
                e["kev"] = e["kev"] or bool(d.get("kev"))
                if rank.get(sev, 0) > rank.get(e["severity"], 0):
                    e["severity"] = sev

        cves = sorted(cve_map.values(),
                      key=lambda x: (-rank.get(x["severity"], 0), -x["n"]))[:12]
        by_source_list = sorted(
            ({"source": k, "n": v} for k, v in by_source.items()),
            key=lambda x: -x["n"])

        hosts_count = c.execute(
            "SELECT COUNT(DISTINCT host) n FROM findings").fetchone()["n"]
        avg_risk = c.execute("SELECT AVG(risk_score) a FROM runs").fetchone()["a"]

        return {
            "scans": scans,
            "total_findings": total_findings,
            "severity": severity,
            "kev": kev,
            "cve": len(cve_map),
            "hosts": hosts_count,
            "avg_risk": round(avg_risk) if avg_risk else 0,
            "trend": trend,
            "top_hosts": top_hosts,
            "top_findings": top_findings,
            "cves": cves,
            "by_source": by_source_list,
            "by_owasp": sorted(
                ({"owasp": k, "n": v} for k, v in by_owasp.items()),
                key=lambda x: -x["n"]),
        }

    def assets(self) -> list[dict]:
        """Per-host rollup for the Assets view."""
        c = self.conn
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        hosts: dict[str, dict] = {}
        for r in c.execute("SELECT host, severity FROM findings").fetchall():
            h = hosts.setdefault(r["host"], {"host": r["host"], "findings": 0,
                                             "worst": "info",
                                             "critical": 0, "high": 0})
            h["findings"] += 1
            sv = r["severity"]
            if sv == "critical":
                h["critical"] += 1
            if sv == "high":
                h["high"] += 1
            if rank.get(sv, 0) > rank.get(h["worst"], 0):
                h["worst"] = sv
        return sorted(hosts.values(),
                      key=lambda x: (-rank.get(x["worst"], 0), -x["findings"]))

    def all_findings(self, limit: int = 2000) -> list[dict]:
        """Every finding across all scans, with its scan context, ordered by
        severity then recency, for the Vulnerabilities explorer."""
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        rows = self.conn.execute(
            "SELECT f.payload, r.target, r.started, r.id AS run_id"
            " FROM findings f JOIN runs r ON r.id=f.run_id"
            " ORDER BY r.id DESC").fetchall()
        out = []
        for r in rows:
            try:
                d = json.loads(r["payload"])
            except (json.JSONDecodeError, TypeError):
                continue
            out.append({
                "severity": d.get("severity", "info"),
                "title": d.get("title", ""),
                "host": d.get("host", ""),
                "location": d.get("location", d.get("host", "")),
                "source_tool": d.get("source_tool", ""),
                "cves": d.get("cves", []),
                "cvss": d.get("cvss"),
                "kev": d.get("kev", False),
                "owasp": d.get("owasp"),
                "target": r["target"],
                "scan": r["started"],
            })
        out.sort(key=lambda x: (-rank.get(x["severity"], 0), -(x["cvss"] or 0)))
        return out[:limit]

    def delete_run(self, run_id: int) -> None:
        self.conn.execute("DELETE FROM findings WHERE run_id=?", (run_id,))
        self.conn.execute("DELETE FROM runs WHERE id=?", (run_id,))
        self.conn.commit()

    # -- scheduled scans --------------------------------------------------

    def add_schedule(self, target, scope, runners, port_profile, title,
                     interval_minutes, next_run) -> int:
        cur = self.conn.execute(
            "INSERT INTO schedules (target, scope, runners, port_profile, title,"
            " interval_minutes, next_run, enabled) VALUES (?,?,?,?,?,?,?,1)",
            (target, json.dumps(scope), json.dumps(runners), port_profile, title,
             interval_minutes, next_run))
        self.conn.commit()
        return cur.lastrowid

    def list_schedules(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM schedules ORDER BY id DESC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["scope"] = json.loads(d.get("scope") or "[]")
            d["runners"] = json.loads(d.get("runners") or "[]")
            out.append(d)
        return out

    def delete_schedule(self, sid: int) -> None:
        self.conn.execute("DELETE FROM schedules WHERE id=?", (sid,))
        self.conn.commit()

    def due_schedules(self, now_iso: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM schedules WHERE enabled=1 AND next_run<=?", (now_iso,)
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["scope"] = json.loads(d.get("scope") or "[]")
            d["runners"] = json.loads(d.get("runners") or "[]")
            out.append(d)
        return out

    def mark_fired(self, sid: int, last_run: str, next_run: str) -> None:
        self.conn.execute(
            "UPDATE schedules SET last_run=?, next_run=? WHERE id=?",
            (last_run, next_run, sid))
        self.conn.commit()

    # -- stored-to-stored comparison -------------------------------------

    def compare_target(self, target: str) -> dict:
        ids = [r["id"] for r in self.conn.execute(
            "SELECT id FROM runs WHERE target=? ORDER BY id DESC LIMIT 2",
            (target,)).fetchall()]
        if len(ids) < 2:
            return {"enough": False, "new": [], "resolved": [], "unchanged": []}
        cur, prev = self.findings_for_run(ids[0]), self.findings_for_run(ids[1])
        new = [f.to_dict() for fid, f in cur.items() if fid not in prev]
        resolved = [f.to_dict() for fid, f in prev.items() if fid not in cur]
        unchanged = [f.to_dict() for fid, f in cur.items() if fid in prev]
        return {"enough": True, "cur_id": ids[0], "prev_id": ids[1],
                "new": new, "resolved": resolved, "unchanged": unchanged}

    def close(self) -> None:
        self.conn.close()
