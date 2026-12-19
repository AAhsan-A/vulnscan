"""Background scheduler for recurring scans.

A daemon thread wakes periodically, finds schedules whose next run time has
passed, and launches them through the same JobManager the UI uses. Each firing
reschedules itself by its interval.
"""
from __future__ import annotations

import datetime as dt
import threading

from ..config import Config
from ..storage.db import Store


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _iso(d: dt.datetime) -> str:
    return d.isoformat(timespec="seconds")


class Scheduler:
    def __init__(self, job_manager, db_path: str, base_config: Config,
                 tick_seconds: int = 30):
        self.jm = job_manager
        self.db_path = db_path
        self.base = base_config
        self.tick = tick_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(self.tick):
            try:
                self._fire_due()
            except Exception:  # noqa: BLE001 - never let the loop die
                pass

    def _fire_due(self) -> None:
        store = Store(self.db_path)
        try:
            due = store.due_schedules(_iso(_now()))
            for s in due:
                cfg = Config(
                    scope=s["scope"] or self.base.scope,
                    runners=s["runners"] or self.base.runners,
                    port_profile=s.get("port_profile") or "common",
                    assessor=self.base.assessor,
                    organization=self.base.organization,
                )
                try:
                    cfg.assert_in_scope(s["target"])
                except Exception:  # noqa: BLE001 - out of scope, skip but reschedule
                    pass
                else:
                    title = s.get("title") or f"Scheduled scan: {s['target']}"
                    self.jm.start(s["target"], title, cfg)
                interval = max(1, int(s.get("interval_minutes") or 60))
                nxt = _now() + dt.timedelta(minutes=interval)
                store.mark_fired(s["id"], _iso(_now()), _iso(nxt))
        finally:
            store.close()
