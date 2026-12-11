from __future__ import annotations

import json
import os
import threading
import time
from contextvars import ContextVar, copy_context
from pathlib import Path

from rangers.core.paths import DB_NAME
from rangers.core.runtime import WorkspaceLease, check_cancelled
from rangers.core.sessions import SessionLog
from rangers.core.state import StateRepo, new_id

ACTIVE_JOB_CANCEL = ContextVar("rangers_job_cancel", default=None)


class JobCancelled(BaseException):
    """Must not be swallowed by source adapters' recoverable Exception handlers."""


def check_job_cancelled():
    check_cancelled()
    signal = ACTIVE_JOB_CANCEL.get()
    if signal is not None and signal.is_set():
        raise JobCancelled()


def submit_job_work(pool, fn, *args, **kwargs):
    context = copy_context()
    def run():
        check_job_cancelled()
        result = fn(*args, **kwargs)
        check_job_cancelled()
        return result
    return pool.submit(context.run, run)


class JobManager:
    def __init__(self):
        self.condition = threading.Condition()
        self.active = {}
        self.records = {}
        self.executing = 0

    @staticmethod
    def key(ws):
        return os.path.normcase(str(Path(ws).resolve()))

    def running(self, ws):
        with self.condition:
            return self.key(ws) in self.active

    def status(self, ws):
        path = Path(ws) / DB_NAME
        if not path.is_file():
            return {}
        with SessionLog(path).connection() as conn:
            row = conn.execute("SELECT payload_json FROM session_event WHERE kind='job.state' ORDER BY seq DESC LIMIT 1").fetchone()
            if not row:
                return {}
            data = json.loads(row[0])
            lease = conn.execute("SELECT expires FROM workspace_lease WHERE id=1").fetchone()
        if data["state"] in ("queued", "running", "cancelling") and not self.running(ws):
            if not lease or lease[0] <= time.time():
                data = {**data, "state": "interrupted", "error": "Job process ended; retry explicitly."}
        return data

    def cancel(self, ws):
        with self.condition:
            record = self.active.get(self.key(ws))
            if record is None:
                return False
            state, log = self.records[self.key(ws)]
            if state["state"] in ("done", "failed", "cancelled"):
                return False
            state.update(state="cancelling", updated=time.time())
            log.append("job.state", state)
            record.set()
            self.condition.notify_all()
            return True

    def submit(self, ws, label, work, *, descriptor=None, max_workers=3):
        ws = Path(ws)
        key = self.key(ws)
        cancel = threading.Event()
        log = SessionLog(ws / DB_NAME)
        state = {"job_id": new_id("job"), "state": "queued", "label": label, "stage": "",
                 "started": time.time(), "finished": None, "error": "", "descriptor": descriptor,
                 "retry_mode": "restart"}
        with self.condition:
            if key in self.active or len(self.active) >= 64:
                return False
            self.active[key] = cancel
            self.records[key] = (state, log)

        def update(**fields):
            with self.condition:
                if cancel.is_set() and fields.get("state") in ("running", "done"):
                    raise JobCancelled()
                state.update(fields)
                state["updated"] = time.time()
                log.append("job.state", state)

        def progress(stage):
            check_job_cancelled()
            update(stage=str(stage), state="running")

        def run():
            repo = None
            acquired = False
            token = ACTIVE_JOB_CANCEL.set(cancel)
            try:
                with self.condition:
                    while self.executing >= max_workers and not cancel.is_set():
                        self.condition.wait(.2)
                    check_job_cancelled()
                    self.executing += 1
                    acquired = True
                repo = StateRepo(ws / DB_NAME)
                with WorkspaceLease(repo.db_path):
                    check_job_cancelled()
                    update(state="running")
                    repo.add_event("analyze.start", {"job_id": state["job_id"], "label": label})
                    result = work(ws, repo, progress)
                    check_job_cancelled()
                    update(state="done", stage="", finished=time.time(), result=result if isinstance(result, dict) else {})
                    repo.add_event("analyze.done", {"job_id": state["job_id"], "label": label})
            except JobCancelled:
                update(state="cancelled", finished=time.time())
                if repo:
                    repo.add_event("analyze.cancelled", {"job_id": state["job_id"]})
            except Exception as exc:
                update(state="failed", finished=time.time(), error=f"{type(exc).__name__}: {exc}")
                if repo:
                    repo.add_event("analyze.failed", {"job_id": state["job_id"], "label": label, "error": state["error"]})
            finally:
                ACTIVE_JOB_CANCEL.reset(token)
                if repo:
                    repo.close()
                with self.condition:
                    self.active.pop(key, None)
                    self.records.pop(key, None)
                    if acquired:
                        self.executing -= 1
                    self.condition.notify_all()

        try:
            update()
            threading.Thread(target=run, name=f"job-{ws.name}", daemon=True).start()
        except BaseException:
            with self.condition:
                self.active.pop(key, None)
                self.records.pop(key, None)
            raise
        return True


JOBS = JobManager()
