"""Background jobs (index builds and exports) shown in the GUI's Activities pane."""

from __future__ import annotations

import itertools
import threading
import sys
import time
import traceback
from typing import Callable

from .. import account, awake, sourcereads
from ..account import Cancelled      # raised by Job.check_cancelled, and by a read the cancel ended
from .state import ApiError, scrub


CANCELLABLE = ("export", "analysis", "index")


class Job:
    def __init__(self, job_id: str, kind: str, title: str, **meta):
        self.id, self.kind, self.title, self.meta = job_id, kind, title, meta
        self.progress: float | None = None  # None means indeterminate
        self.status = "running"             # running | done | error | cancelled
        self.message = ""
        self.started = time.time()
        self.finished: float | None = None
        self.cancel_requested = threading.Event()
        self.cancellable = kind in CANCELLABLE
        # told of a source that does not answer, and whether its reads are to end
        self.asker = account.Asker(self.cancel_requested if self.cancellable else None)
        self.account = account.Account()    # what the disk's source does not give it, whatever the job is
        self.waits = None                   # an analysis's Waits (state.py): its reads waiting out an outage
        self.stands_for: str | None = None  # an analysis's: what its disk's name stood for when it was started (standsfor.of)
        self.exports: list | None = None    # an export's manifest (none: no rows), for its end line (case.manifest_summary)
        self.record = None                  # the "gui started" line of the request that started it (case.py)
        self._ended_hook = None             # JobManager's on_end, once both the job and its record are known
        self._end_lock = threading.Lock()

    def attach_record(self, start, on_end) -> None:
        """The examination record's start line of the request that started this job, and what writes its end line:
        at once if the job has ended already (a fast job can end before its request's handler gets here)."""
        with self._end_lock:
            self.record, self._ended_hook = start, on_end
            ended = self.finished is not None
        if ended:
            on_end(self)

    def update(self, message: str | None = None, progress: float | None = None) -> None:
        if message is not None:
            self.message = scrub(message)
        self.progress = progress

    def check_cancelled(self) -> None:
        if self.cancel_requested.is_set():
            raise Cancelled()

    def to_json(self) -> dict:
        out = {"id": self.id, "kind": self.kind, "title": self.title, "progress": self.progress,
               "status": self.status, "message": self.message, "started": self.started,
               "finished": self.finished, "cancellable": self.cancellable, **self.meta}
        if self.status == "running":
            ending = self.cancellable and self.cancel_requested.is_set()
            trying = "" if ending else scrub(self.asker.text())
            if ending:              # until it has ended: a step under way (a file being parsed) can take a while
                out["cancel_requested"] = True
            if trying:
                out["source_trying"] = trying
            out["message"] = ". ".join(filter(None, (       # so that a person can decide to cancel
                self.message, self.account.progress, trying[:1].upper() + trying[1:], "Cancelling" if ending else "")))
        if self.waits is not None:
            # the job's time with no read waiting out an outage, while it runs too: a pace taken from `started`
            # counts the waits (asked by the cdexp MCP server, 2026-11-12)
            waited = self.waits.waited()
            out["busy_seconds"] = round(max(0.0, (self.finished or time.time()) - self.started - waited), 1)
            if waited >= 0.05 and "outage_waited_seconds" not in out:
                out["outage_waited_seconds"] = round(waited, 1)
            if "source_waiting" in out:
                # what is left of the wait, not only its length (`source_waiting`'s text): the seconds until the
                # soonest waiting read tries the source again, as a 503 source_waiting's retry_after gives it (asked
                # by the cdexp MCP server, 2026-11-12). It may fail again and wait longer: when the answer can next
                # change, not when the source is back
                left = self.waits.left()
                if left is not None:
                    out["source_waiting_left"] = left
        return out


class JobManager:
    def __init__(self):
        self.lock = threading.Lock()
        self.jobs: dict[str, Job] = {}
        self._ids = itertools.count(1)

    def start(self, kind: str, title: str, work: Callable[[Job], str | None], **meta) -> Job:
        with self.lock:
            job = Job(str(next(self._ids)), kind, title, **meta)
            self.jobs[job.id] = job

        def run():
            try:
                try:
                    with account.use(job.account), account.asked_by(job.asker), job.asker.ending(), awake.held():
                        message = work(job)
                finally:                    # before the status says it has ended, and however it ends
                    if job.account.short:
                        job.meta["source_failures"] = job.account.summary()
                    asked = job.account.asked.summary(job.account)
                    if asked is not None:
                        job.meta["source_reads"] = asked
                    if job.account.reads:   # a read that failed with no request of its own (a network share's, or of
                        job.meta.setdefault("read_failures", job.account.reads)    # a place known not to be given)
                if (job.meta.get("source_reads") or {}).get("changed"):
                    message = ". ".join(filter(None, (message, sourcereads.CHANGED_NOTE)))
                job.status, job.progress = "done", 1.0
                if message:
                    job.message = scrub(message)
            except Cancelled:
                job.status = "cancelled"
                job.message = "Cancelled. " + job.message
            except ApiError as exc:
                job.status, job.message = "error", scrub(exc.message)
            except Exception as exc:  # report, don't kill the server
                job.status, job.message = "error", scrub(f"{type(exc).__name__}: {exc}")
                # One scrubbed, escaped line, as the server logs a failed request: never a raw traceback, which
                # could quote a SAS URL or a file name holding terminal escapes. The innermost frame says where.
                from ..cli import _printable

                frame = traceback.extract_tb(exc.__traceback__)[-1]
                print(_printable(scrub(f"cdexp gui: job {job.id} ({job.kind}) failed at {frame.filename}:"
                                       f"{frame.lineno}: {type(exc).__name__}: {exc}")), file=sys.stderr)
            finally:
                job.account.over()
                if "progress_phase" in job.meta:
                    job.meta["progress_phase"] = None       # a phase is of a running job: none once it has ended
                with job._end_lock:
                    job.finished = time.time()
                    hook = job._ended_hook if job.record is not None else None
                if hook is not None:
                    try:
                        hook(job)
                    except Exception as exc:        # the record's writer says its own failures; nothing else may stop here
                        print(f"cdexp gui: job {job.id}: its end was not recorded: {type(exc).__name__}", file=sys.stderr)

        threading.Thread(target=run, name=f"cdexp-job-{job.id}", daemon=True).start()
        return job

    def get(self, job_id: str) -> Job:
        with self.lock:
            job = self.jobs.get(job_id)
        if job is None:
            raise ApiError(404, f"no job {job_id}", "no_job")
        return job

    def list(self) -> list[dict]:
        with self.lock:
            return [job.to_json() for job in self.jobs.values()]

    def clear_finished(self) -> None:
        with self.lock:
            self.jobs = {k: v for k, v in self.jobs.items() if v.status == "running"}
