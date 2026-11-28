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
needs_review->passed/blocked (a named reviewer with a reason); passed->delisted (blocking re-check) or
passed->needs_review (tool definitions changed, below). Anything else raises.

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

## MCP tool definitions after listing (P3-9)

When an MCP server is listed, the sandbox run's tool definitions (names, descriptions, schemas) and their hash
are stored with the listing (`records/<id>/tools.json`). On every re-check the sandbox lists the tools again. If
the hash differs while the files are the same (no new submission; a "rug pull"), the listing logs a
`changed_after_listing` event, moves **passed -> needs_review** (files back into quarantine), and keeps the diff
(`tool_change.json`: tools added, removed, and per-field before/after for descriptions and schemas) for the
listing page. A blocking re-check still delists. A re-check that returns no tools cannot compare and is logged,
not treated as a change. A reviewer who passes the listing again makes the new tools the baseline; blocking it
leaves the baseline alone. Tool text comes from the server, so it is size-capped and HTML-escaped on the page.

## The web UI runs the full flow (P3-10)

One command (Git Bash on Windows, or inside the Ubuntu WSL distro):

```sh
bash scripts/start_ui_full.sh        # then open http://127.0.0.1:8000/
# PowerShell: wsl -d Ubuntu -u root -- bash /mnt/c/Users/<you>/agent-trust-pipeline/scripts/start_ui_full.sh
```

From Windows the script re-runs itself inside the Ubuntu distro with `wsl.exe`. It runs as root only to set things
up, then starts the UI as a **dedicated system user** (`atp-ui`: no login shell, no password, groups: only `docker`) in a
systemd unit (`atp-ui-web`) with `NoNewPrivileges`, an empty capability set, a read-only filesystem, the repository
read-only, and one writable place: the output root. The docker group is what lets it start the scanner containers and the
sandbox; on both engines that is equivalent to root over docker, so keep the UI local and single-user. Its Python
environment (`/opt/atp-ui-venv`, hash-locked deps) is root-owned, so the UI cannot change its own code or dependencies.
The output root lives on the WSL disk (`/var/lib/atp-ui/out`, or `$ATP_OUT`), never on a Windows drive: the UI refuses to
start with an output folder under `/mnt/` (`outroot.py`). Older results are copied over once with
`scripts/migrate_out.py` (verified by SHA-256; the old folder is left for you to delete). Stop it with Ctrl+C or
`wsl -d Ubuntu -u root -- systemctl stop atp-ui-web`. `NVIDIA_API_KEY` reaches the judge through `WSLENV` and the unit by
name, never a file. Why inside the distro: the gVisor engine is only reachable from there. The isolation of submitted code
is the sandbox, which is unchanged. In the form pick `fixtures/benign/greeter` (ends **Passed (listed)**) or
`fixtures/malicious/env-exfil` (ends **Blocked (quarantined)**); the judge box is on by default and stays advisory.
Every UI scan is `web/listing_runner.py`: fetch -> quarantine -> Phase 1 -> judge -> Phase 2 -> final gate -> a
listing, shown on the progress page and under Listings. Without the sandbox engine (for example the container-based
`scripts/start_ui.sh`) a scan ends in Needs review with the reason, never Passed.

Code: `listing/` (`states`, `log`, `quarantine`, `store`, `view`, `lifecycle`). Tests: `tests/test_listing_*.py`,
`tests/test_web_listings.py`. The marketplace's own upload form and download service are not part of this task.
