"""Background scan jobs for the web UI: a queue served by ONE worker thread, so at most
one scan runs at a time. Job state lives in memory (it is a local, single-user tool);
finished scans are durable in out/<files-hash>/<manifest-key>/ and listed by the History page.
"""
from __future__ import annotations

import json
import shutil
import threading
import time
import traceback
import uuid
from dataclasses import dataclass, field

from intake.agent_root import NeedsChoice

from . import failures, steps

# A running job's marker (target and step events only): removed when the job ends, so one left on disk at startup means
# the service stopped mid-scan (tests/test_interrupted_jobs.py).
RUNNING_DIR = ".jobs-running"

# Adapter groups (run.py _ADAPTERS) -> what the progress page shows.
ENGINE_LABELS = {
    "gitleaks": "gitleaks",
    "semgrep_bandit": "semgrep + bandit",
    "skillspector": "skillspector",
    "aguara": "aguara",
    "cisco": "cisco-skill-scanner",
    "deps": "osv-scanner + syft + grype",
    "avscan": "ClamAV + YARA",
}


@dataclass
class Job:
    id: str
    label: str
    source: str
    commit: str
    manifest: str | None = None       # seller manifest path (validated by the app), or None
    judge: bool = False               # run the advisory AI judge
    status: str = "queued"            # queued | running | done | error
    stage: str = ""
    running: list = field(default_factory=list)
    done: list = field(default_factory=list)
    submitted: float = field(default_factory=time.time)
    started: float | None = None
    finished: float | None = None
    result_hash: str | None = None    # files hash (out/<files-hash>/...)
    result_manifest: str | None = None  # manifest sha256 or "no-manifest"
    gate: str | None = None
    grade: str | None = None
    error: str | None = None
    listing_id: str | None = None     # the listing this scan created (web/listing_runner.py)
    listing_state: str | None = None  # submitted | scanning | blocked | needs_review | passed | delisted
    listing_reason: str | None = None # why, from the state log
    run_id: str | None = None         # this scan's run id: only result files stamped with it are shown (listing/runmark.py)
    events: list = field(default_factory=list)   # (time, event, value): the flowchart is drawn from this (web/steps.py)
    cleanup: str | None = None        # a folder to delete when the job ends (an unpacked upload)
    ref: str = ""                     # branch/tag from a github /tree/ link
    subpath: str = ""                 # folder inside the repository to scan (from the link, or chosen by the user)
    candidates: list = field(default_factory=list)   # agent folders found when several: the user picks one
    force: bool = False               # Re-scan: skip the reuse of an earlier result
    reused: dict | None = None        # set when an earlier result with the same fingerprint is shown ({"scanned_at", "judge_date"})

    @property
    def result_key(self) -> str | None:
        """'<files-hash>/<manifest-key>' -- the /result/ URL path -- once done."""
        if self.result_hash is None or self.result_manifest is None:
            return None
        return f"{self.result_hash}/{self.result_manifest}"

    def elapsed(self) -> float:
        if self.started is None:
            return 0.0
        return (self.finished or time.time()) - self.started


class ScanJobs:
    """runner(source, commit, out_root, progress, source_name, manifest=None, judge=False)
    -> (out_dir, score, ...)."""

    def __init__(self, runner, out_root):
        self._runner = runner
        self._out_root = str(out_root)
        self._jobs: dict = {}
        self._order: list = []
        self._queue: list = []
        self._lock = threading.Lock()
        self._wake = threading.Condition(self._lock)
        self._recover_interrupted()                     # before any new job can write a marker
        self._worker = threading.Thread(target=self._loop, name="scan-worker", daemon=True)
        self._worker.start()

    # -- public ------------------------------------------------------------
    def submit(self, *, source: str, commit: str, label: str, manifest: str | None = None,
               judge: bool = False, cleanup: str | None = None, ref: str = "", subpath: str = "",
               force: bool = False) -> str:
        job = Job(id=uuid.uuid4().hex[:16], label=label, source=source, commit=commit,
                  manifest=manifest, judge=judge, cleanup=cleanup, ref=ref, subpath=subpath, force=force)
        with self._wake:
            self._jobs[job.id] = job
            self._order.append(job.id)
            self._queue.append(job.id)
            self._wake.notify()
        return job.id

    def get(self, job_id: str):
        with self._lock:
            return self._jobs.get(job_id)

    def all(self) -> list:
        with self._lock:
            return [self._jobs[j] for j in self._order]

    # -- interrupted jobs ----------------------------------------------------
    def _marker(self, job_id: str):
        from pathlib import Path
        return Path(self._out_root) / RUNNING_DIR / f"{job_id}.json"

    def _write_marker(self, job: Job) -> None:
        """Best effort: a marker that cannot be written only loses the restart record, never the scan."""
        try:
            p = self._marker(job.id)
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix(".tmp")
            tmp.write_text(json.dumps({"id": job.id, "label": failures.redact(job.label), "started": job.started,
                                       "events": [list(ev) for ev in job.events]}), encoding="utf-8")
            tmp.replace(p)
        except OSError:
            pass

    def _clear_marker(self, job: Job) -> None:
        try:
            self._marker(job.id).unlink()
        except OSError:
            pass

    def _recover_interrupted(self) -> None:
        """Every marker left by a previous run of the service is a scan that never finished: record it as failed
        (History + scan-failures.log) and remove the marker."""
        from pathlib import Path
        d = Path(self._out_root) / RUNNING_DIR
        if not d.is_dir():
            return
        for p in sorted(d.glob("*.json")):
            try:
                m = json.loads(p.read_text(encoding="utf-8"))
                if not isinstance(m, dict):
                    raise ValueError("not an object")
            except (OSError, ValueError):
                m = {}
            events = [tuple(ev) for ev in (m.get("events") or []) if isinstance(ev, (list, tuple)) and len(ev) == 3]
            failures.record_interrupted(self._out_root, str(m.get("id") or p.stem), str(m.get("label") or "unknown"),
                                        steps.failed_phase(events))
            try:
                p.unlink()
            except OSError:
                pass

    # -- worker ------------------------------------------------------------
    def _progress(self, job: Job):
        def cb(event, value):
            with self._lock:
                job.events.append((time.time(), event, str(value)))
                if event == "stage":
                    job.stage = str(value)
                    self._write_marker(job)
                elif event == "engine_start":
                    label = ENGINE_LABELS.get(value, str(value))
                    if label not in job.running:
                        job.running.append(label)
                elif event == "engine_done":
                    label = ENGINE_LABELS.get(value, str(value))
                    if label in job.running:
                        job.running.remove(label)
                    if label not in job.done:
                        job.done.append(label)
        return cb

    def _loop(self):
        while True:
            with self._wake:
                while not self._queue:
                    self._wake.wait()
                job = self._jobs[self._queue.pop(0)]
                job.status, job.started = "running", time.time()
            self._write_marker(job)
            try:
                extra = {k: v for k, v in (("ref", job.ref), ("subpath", job.subpath), ("force", job.force)) if v}
                result = self._runner(job.source, job.commit, self._out_root,
                                      self._progress(job), job.label, manifest=job.manifest,
                                      judge=job.judge, **extra)
                out_dir, score = result[0], result[1]
                info = result[3] if len(result) > 3 and isinstance(result[3], dict) else {}
                with self._lock:
                    if out_dir is not None:                   # a scan that never produced results has none
                        job.result_hash = out_dir.parent.name
                        job.result_manifest = out_dir.name
                    job.gate = score.get("gate")
                    job.grade = score.get("composite_grade")
                    job.listing_id = info.get("listing_id")
                    job.listing_state = info.get("state")
                    job.listing_reason = info.get("reason")
                    job.run_id = info.get("run_id")
                    job.reused = info.get("reused") if isinstance(info.get("reused"), dict) else None
                    job.status = "done"
            except NeedsChoice as nc:         # several agent folders: not a failure, the user picks one
                with self._lock:
                    job.candidates = list(nc.candidates)
                    job.status = "choose"
            except Exception as exc:          # the UI must survive any scan failure
                with self._lock:
                    job.error = failures.redact(f"{type(exc).__name__}: {exc}")
                traceback.print_exc()
                job.finished = time.time()
                # The audit record (History + out/scan-failures.log) is written BEFORE the job shows "error", so a
                # failed scan is never visible without its record. record() never raises; the status is set anyway.
                try:
                    phase = steps.failed_phase(job.events)
                    number = [k for k, _, _ in steps.PHASES].index(phase) + 1
                    label = next(l for k, l, _ in steps.PHASES if k == phase)
                    failures.record(self._out_root, job, phase, label, number)
                finally:
                    with self._lock:
                        job.status = "error"
            finally:
                self._clear_marker(job)
                with self._lock:
                    job.finished = time.time()
                    job.running = []
                if job.cleanup:
                    shutil.rmtree(job.cleanup, ignore_errors=True)       # the unpacked upload; the quarantine holds its own copy
