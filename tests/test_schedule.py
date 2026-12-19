import sys, os, tempfile, datetime as dt
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulnscan.storage.db import Store
from vulnscan.models import ScanReport, Finding, Severity


def _store():
    d = tempfile.mkdtemp()
    return Store(os.path.join(d, "t.db"))


def test_schedule_crud_and_due():
    s = _store()
    past = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)).isoformat()
    future = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)).isoformat()
    s.add_schedule("127.0.0.1", ["127.0.0.1"], ["portscan"], "common", "t", 60, past)
    s.add_schedule("10.0.0.1", ["10.0.0.0/8"], ["portscan"], "common", "t2", 30, future)
    assert len(s.list_schedules()) == 2
    due = s.due_schedules(dt.datetime.now(dt.timezone.utc).isoformat())
    assert len(due) == 1 and due[0]["target"] == "127.0.0.1"
    assert due[0]["scope"] == ["127.0.0.1"]
    s.mark_fired(due[0]["id"], past, future)
    assert s.due_schedules(dt.datetime.now(dt.timezone.utc).isoformat()) == []
    s.delete_schedule(due[0]["id"])
    assert len(s.list_schedules()) == 1


def _run(target, findings):
    return ScanReport(target=target, title="t", started="2026-01-01T00:00:00",
                      finished="2026-01-01T00:01:00", findings=findings)


def test_compare_target():
    s = _store()
    f1 = Finding(host="h", port=80, title="Open port 80", source_tool="portscan")
    f2 = Finding(host="h", port=22, title="Open port 22", source_tool="portscan")
    s.save(_run("h", [f1, f2]))        # scan 1: ports 80, 22
    s.save(_run("h", [f1]))            # scan 2: only 80 (22 resolved)
    d = s.compare_target("h")
    assert d["enough"] is True
    resolved_titles = [x["title"] for x in d["resolved"]]
    assert any("22" in t for t in resolved_titles)
    assert len(d["new"]) == 0


def test_compare_needs_two_runs():
    s = _store()
    s.save(_run("h", [Finding(host="h", title="x", source_tool="portscan")]))
    assert s.compare_target("h")["enough"] is False
