# Listing states and quarantine (Phase 3, P3-7)

```
submitted -> scanning -> Blocked (quarantined) | Needs review | Passed (listed) -> delisted
```

| State | Meaning | Files are |
|---|---|---|
| submitted | upload received, scan not started | quarantined |
| scanning | scan running | quarantined |
| blocked | the gate said Blocked; final (a new upload is a new submission) | quarantined |
| needs_review | the gate said NotRated, or the scan could not be completed or confirmed | quarantined until a reviewer decides |
| passed | the gate said Passed on the exact files hash that was submitted | released to the listed store |
| delisted | a later re-check blocked it, or its listed files no longer match their hashes | quarantined again |

Allowed changes are exactly: submitted->scanning; scanning->blocked/needs_review/passed;
needs_review->passed/blocked (a named reviewer with a reason); passed->delisted. Anything else raises.

**Quarantine** (`listing/quarantine.py`): files are stored as blobs named by their SHA-256 (original names
exist only inside `manifest.json`), owner-only on POSIX, symlinks refused. Nothing runs, imports or installs
them. There is no function that returns file contents or paths; the only way out is `scan_copy`, which rebuilds
the tree for the scanner after re-hashing every blob and refuses manifest paths that could escape. Moving to the
listed store re-verifies every blob first.

**Fail closed:** a crashing scan, an unknown gate, a result for different files, a blob that changed, or a
Phase 1 pass with no Phase 2 sandbox result (`pipeline_runner` without `final_fn`) all end in needs_review, never
passed.

**State log** (`records/<id>/log.jsonl`): every change has time, from -> to, a reason and evidence (gate, files
hash, rules that fired, reviewer), hash-chained so editing, removing or reordering an entry is detected. Re-checks
that do not change the state are logged as `recheck` events.

**Web UI:** `/listings` and `/listing/<id>` show the state and the log. They read records only
(`listing/view.py`), with no access to the quarantine store: no file contents, no file names, no download route.

## The full flow (P3-8)

`python -m listing scan <dir> --name NAME` submits a directory and runs, on the verified scan copy:
Phase 1 (`run.run_pipeline`) -> advisory AI judge (inside Phase 1, after the rated outputs are frozen; it can
only add notes) -> Phase 2 sandbox (gVisor, canary secrets only) -> final gate (`scoring.phase2.final_score` with
the approved known-bad host list). The listing state follows the final gate. If Phase 1 is already Blocked the
sandbox is not run. If the sandbox cannot run (engine down, runtime missing, crash) or answers for other files,
the gate is NotRated and the listing goes to needs_review with that reason in the log, never passed. Run it from
the Ubuntu WSL distro (the native gVisor engine; see sandbox-setup.md): from plain Windows the sandbox is
unavailable and every listing ends in needs_review. Every log entry carries the per-stage gates.

Code: `listing/` (`states`, `log`, `quarantine`, `store`, `view`, `lifecycle`). Tests: `tests/test_listing_*.py`,
`tests/test_web_listings.py`. The marketplace's own upload form and download service are not part of this task.
