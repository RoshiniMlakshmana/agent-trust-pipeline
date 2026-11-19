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

Code: `listing/` (`states`, `log`, `quarantine`, `store`, `view`, `lifecycle`). Tests: `tests/test_listing_*.py`,
`tests/test_web_listings.py`. The marketplace's own upload form and download service are not part of this task.
