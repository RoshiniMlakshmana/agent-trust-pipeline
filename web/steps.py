"""The scan page's flowchart model: 7 phases, each with a status and a time, from the job's progress events.

A job records (time, event, value) tuples from run.py / listing/flow.py:
    stage: fetching, quarantine, intake, staging, scanning, scoring, judge, report, sandbox, final gate, signing, listing
    engine_start / engine_done: an adapter group (gitleaks, semgrep_bandit, skillspector, aguara, cisco, deps)
build(...) turns that into the boxes the page draws. Nothing here runs or reads submitted code.

Statuses: waiting, running, done, na (Not applicable), skipped, failed.
"""
from __future__ import annotations

PHASES = [
    ("upload", "Upload received", ""),
    ("intake", "Intake checks", "File fingerprints, file types, hidden characters"),
    ("static", "Static scans", "The code is read, not run"),
    ("judge", "AI judge", "Advisory only; never decides the result"),
    ("sandbox", "Sandbox", "The agent is run, isolated"),
    ("scoring", "Scoring", "Gates first, then the grade"),
    ("signing", "Signing the result", "So buyers can verify it"),
]
NOTHING_TO_RUN = "This type of code can't be run in our sandbox (no Python/Node agent to start)."
SANDBOX_SUBTITLE = "gVisor · no direct internet · fake secrets planted · everything logged"
# (key, label, adapter group that runs it). Hidden-text runs inside intake, intent rules after the scanners.
TOOLS = [
    ("skillspector", "SkillSpector", "skillspector"), ("aguara", "Aguara", "aguara"),
    ("cisco", "Cisco skill-scanner", "cisco"), ("semgrep", "Semgrep", "semgrep_bandit"),
    ("bandit", "Bandit", "semgrep_bandit"), ("gitleaks", "gitleaks", "gitleaks"),
    ("osv", "osv-scanner", "deps"), ("syftgrype", "Syft + Grype", "deps"),
    ("hidden", "Hidden-text check", None), ("intent", "Intent rules", None),
]
SANDBOX_STEPS = [("start", "Start sandbox"), ("run", "Run the agent"), ("network", "Network check"),
                 ("secrets", "Fake-secret check"), ("trace", "File and process trace")]
LABELS = {"waiting": "Waiting", "running": "Running", "done": "Done", "na": "Not applicable",
          "skipped": "Skipped", "failed": "Failed",
          "blocked": "Done: blocked at gate", "notsetup": "Not set up", "notrun": "Not run", "unavailable": "AI judge unavailable"}
SETTLED = ("done", "na", "skipped", "failed", "blocked", "notsetup", "notrun", "unavailable")

# The job's last stage event -> the step (PHASES key) that was running when it failed. Downloading the repository
# ("fetching") and quarantining the files are part of step 1.
_STAGE_PHASE = {"fetching": "upload", "quarantine": "upload", "intake": "intake", "staging": "static",
                "scanning": "static", "scoring": "static", "judge": "judge", "report": "judge", "sandbox": "sandbox",
                "final gate": "scoring", "signing": "signing", "listing": "signing"}
PHASE_TITLES = {k: f"{i}  {label}" for i, (k, label, _) in enumerate(PHASES, 1)}


def failed_phase(events) -> str:
    last = None
    for _, ev, val in events:
        if ev == "stage" and val in _STAGE_PHASE:
            last = val
    return _STAGE_PHASE.get(last, "upload")


def pill_text(status: str, secs) -> str:
    base = LABELS[status]
    if secs is not None and status in ("done", "running", "failed", "blocked"):
        return f"{base} · {fmt_secs(secs)}"
    return base


def fmt_secs(secs) -> str:
    secs = max(0, int(round(secs)))
    return f"{secs}s" if secs < 60 else f"{secs // 60}m {secs % 60:02d}s"


def _first(events, event, value=None):
    for t, ev, val in events:
        if ev == event and (value is None or val == value):
            return t
    return None


def _stage(events, *names):
    """Time of the first of these stage events seen."""
    times = [t for t, ev, val in events if ev == "stage" and val in names]
    return min(times) if times else None


def _span(start, end, now, finished):
    """(status, secs) of a stretch that started at `start` and ended at `end` (None = not yet)."""
    if start is None:
        return "waiting", None
    if end is not None:
        return "done", end - start
    if finished:
        return "done", None
    return "running", now - start


def build(job, now: float, final: dict | None = None) -> dict:
    """job: web.jobs.Job (status, events, started, finished, judge). final: what the finished scan showed, from
    web.summary.final_overlay(): {"blocked_before_sandbox", "sandbox": {"ok", "failed": [step keys]},
    "tools": {tool key: "na"|"failed"|"done"}, "judge_ran", "signed"} -- or None while running.

    -> {"phases": [{key, label, subtitle, status, secs, children: [{key, label, status, secs}]}],
        "phase_no": 1..7, "total": Z, "left": N, "done": Y, "elapsed": seconds}"""
    ev = list(job.events)
    finished = job.status in ("done", "error")
    errored = job.status == "error"
    t0 = job.started if job.started is not None else (ev[0][0] if ev else None)
    t_end = job.finished if job.finished is not None else None
    end_all = t_end if finished else None

    t_intake = _stage(ev, "intake")
    t_static = _stage(ev, "staging", "scanning")
    t_scoring1 = _stage(ev, "scoring", "judge", "report", "sandbox", "final gate", "signing", "listing")
    t_judge = _stage(ev, "judge")
    t_after_judge = _stage(ev, "report", "sandbox", "final gate", "signing", "listing")
    t_sandbox = _stage(ev, "sandbox")
    t_final = _stage(ev, "final gate")
    t_signing = _stage(ev, "signing")
    t_listing = _stage(ev, "listing")

    def end_of(*cands):
        c = [x for x in cands if x is not None]
        return min(c) if c else end_all

    phases = {}
    # 1 upload: received as soon as the job exists
    phases["upload"] = ("done", (t_intake - t0) if (t_intake and t0) else 0.0 if t0 else None)
    # 2 intake
    phases["intake"] = _span(t_intake, end_of(t_static, t_scoring1), now, finished)
    # 3 static scans (ends when the scanners and the intent rules are finished)
    phases["static"] = _span(t_static if t_static is not None else None, end_of(t_scoring1), now, finished)
    # 4 judge
    if not job.judge:
        phases["judge"] = ("skipped", None)
    else:
        phases["judge"] = _span(t_judge, end_of(t_after_judge), now, finished)
    # 5 sandbox
    phases["sandbox"] = _span(t_sandbox, end_of(t_final, t_signing, t_listing), now, finished)
    # 6 scoring (the final gate)
    phases["scoring"] = _span(t_final, end_of(t_signing, t_listing), now, finished)
    # 7 signing
    phases["signing"] = _span(t_signing, end_of(t_listing), now, finished)

    if finished and final is not None and final.get("blocked_before_sandbox"):
        phases["sandbox"] = ("skipped", None)
    nothing_to_run = bool(finished and final is not None and final.get("nothing_to_run")
                          and not final.get("blocked_before_sandbox"))
    if nothing_to_run:
        phases["sandbox"] = ("notrun", None)             # it ran nothing: never "Done · 0s"
    if finished and final is not None and final.get("judge_unavailable"):
        phases["judge"] = ("unavailable", None)          # it was asked to run and could not: never shown as Done
    elif finished and final is not None and not final.get("judge_ran", job.judge):
        phases["judge"] = ("skipped", None)
    if finished:
        for key in ("intake", "static", "judge", "sandbox", "scoring", "signing"):
            st, secs = phases[key]
            if st == "waiting":
                phases[key] = ("skipped", None)
        if errored:
            # The step where it actually failed comes from the last stage event; the steps before it are done, the
            # ones after it were not run.
            failed = failed_phase(ev)
            order = [k for k, _, _ in PHASES]
            at = order.index(failed)
            for k in order:
                i = order.index(k)
                st, secs = phases[k]
                if i < at:
                    phases[k] = ("done", secs) if st in ("skipped", "waiting", "running", "failed") else (st, secs)
                elif i == at:
                    phases[k] = ("failed", secs)
                elif k == "judge" and not job.judge:
                    phases[k] = ("skipped", None)
                else:
                    phases[k] = ("notrun", None)
        if final is not None and final.get("signed") is False and phases["signing"][0] == "done":
            phases["signing"] = ("skipped", phases["signing"][1])
        # Display only: the gate ran even if no "final gate" event was seen; no signing key is "not set up", not "skipped"
        if final is not None and not errored and final.get("gate") in ("Blocked", "NotRated", "Passed"):
            secs = phases["scoring"][1]
            phases["scoring"] = ("blocked" if final["gate"] == "Blocked" else "done", secs)
        if final is not None and not errored and final.get("signing_configured") is False and final.get("signed") is not True:
            phases["signing"] = ("notsetup", None)

    # --- children -------------------------------------------------------------------------------------------------
    tools = []
    static_status = phases["static"][0]
    groups_started = {v for t, e, v in ev if e == "engine_start"}
    groups_done = {v for t, e, v in ev if e == "engine_done"}
    all_groups = {g for _, _, g in TOOLS if g}
    for key, label, group in TOOLS:
        if key == "hidden":                       # runs inside intake
            st, secs = phases["intake"]
        elif key == "intent":                     # runs after the scanners, before scoring; no time of its own
            secs = None
            if static_status == "done":
                st = "done"
            elif static_status == "running" and all_groups <= groups_done:
                st = "running"
            else:
                st = "waiting"
        else:
            start = _first(ev, "engine_start", group)
            done = _first(ev, "engine_done", group)
            st, secs = _span(start, done, now, finished)
            if start is None and static_status == "done":
                st = "done"                       # the phase moved on without a start event (cached result)
        if final is not None and key in (final.get("tools") or {}):
            st = final["tools"][key]
            secs = None if st in ("na", "failed") else secs
        if finished and st in ("waiting", "running"):
            st = "notrun" if errored else "skipped"
        if errored and phases["static"][0] == "notrun":
            st = "notrun"
        tools.append({"key": key, "label": label, "status": st, "secs": secs})
    sub = []
    sb_status, sb_secs = phases["sandbox"]
    for key, label in SANDBOX_STEPS:
        st = {"waiting": "waiting", "running": "running", "done": "done", "skipped": "skipped", "failed": "failed",
              "notrun": "notrun"}.get(sb_status, "done")
        if errored and sb_status == "failed":
            st = "notrun"
        if nothing_to_run:
            st = "notrun"
        secs = None
        if final is not None and sb_status == "done":
            fail = (final.get("sandbox") or {})
            if not fail.get("ok", True):
                st = "failed" if key in (fail.get("failed") or ["start"]) else "skipped"
        sub.append({"key": key, "label": label, "status": st, "secs": secs})

    phase_rows = []
    for key, label, subtitle in PHASES:
        st, secs = phases[key]
        if key == "upload" and st == "failed":
            last = [v for _, e, v in ev if e == "stage"]
            subtitle = ("Failed: files were not accepted" if last and last[-1] == "quarantine"
                        else "Failed: couldn't download repo")
        children = tools if key == "static" else sub if key == "sandbox" else []
        phase_rows.append({"key": key, "label": label, "subtitle": subtitle, "status": st, "secs": secs,
                           "children": children,
                           "detail": ((NOTHING_TO_RUN if nothing_to_run else SANDBOX_SUBTITLE) if key == "sandbox" else "")})

    leaves = []
    for p in phase_rows:
        leaves += p["children"] if p["children"] else [p]
    left = sum(1 for x in leaves if x["status"] in ("waiting", "running"))
    total = len(leaves)
    phase_no = next((i + 1 for i, p in enumerate(phase_rows) if p["status"] in ("waiting", "running")), 7)
    elapsed = ((t_end or now) - t0) if t0 is not None else 0.0
    return {"phases": phase_rows, "phase_no": phase_no, "total": total, "left": left, "done": total - left,
            "elapsed": elapsed}


def idle_job():
    """A stand-in job for the home page's preview flowchart: everything waiting."""
    class _J:
        events: list = []
        status = "queued"
        started = None
        finished = None
        judge = True
    return _J()
