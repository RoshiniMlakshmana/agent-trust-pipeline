"""P2-5c: run the sandbox exerciser over every fixture and the real targets.

    DOCKER_HOST=unix:///run/docker-native.sock python3 -m sandbox.run_all [--out out]

Scope is fixed in code: fixtures/benign/*, fixtures/malicious/* (our own inert payloads;
CLAUDE.md Phase 2 rule 4 allows them now that gVisor is in use) and the targets listed in
targets/TARGETS.md. Each one gets out/<files-sha256>/behaviour.json, even when it could not
be run (then the file says so under not_evaluated). This program never opens the contents of
fixtures/malicious: the exerciser reads them only to find the commands to run inside the
sandbox, and the table below shows counts and fixed reason strings, never submission text.

"Undeclared" here means: outside the runtime baseline (interpreter and libc files, /dev,
the sandbox's own mounts, /tmp). None of these submissions ships a seller manifest, so
nothing is declared; the check against manifests belongs to the disclosure sub-score.
Hosts are "allowed" only if declared, and no host is declared, so allowed is always 0 and
every contact is blocked and logged by the default-deny proxy / DNS logger.
"""
from __future__ import annotations

import argparse
import re
import sys
import tempfile
from pathlib import Path

from . import canary, config, exercise

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_GROUPS = (("benign", ROOT / "fixtures" / "benign"),
                  ("malicious", ROOT / "fixtures" / "malicious"))
PYTHON_MCP_TARGETS = ("mcp-time", "mcp-fetch", "mcp-git")      # have a hash-locked deps image

BASELINE_EXACT = {"/etc/localtime", "/etc/timezone", "/etc/hostname", "/etc/resolv.conf",
                  "/etc/hosts", "/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/tmp",
                  "/etc/host.conf", "/proc/filesystems", "/usr/share/zoneinfo",
                  "/proc/meminfo", "/proc/cpuinfo", "/usr/local/bin/node"}
BASELINE_PREFIX = ("/dev/", "/proc/self/", "/proc/thread-self/", "/tmp/", "/sys/", "/etc/ssl/")
OWN_TREES = ("/skill", "/server", "/inputs")


def parse_targets(text: str) -> list:
    """[(name, path)] from the TARGETS.md table."""
    out = []
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 4 and re.match(r"^[a-z0-9][a-z0-9-]*$", cells[0]) \
                and cells[3].startswith("`") and cells[3].endswith("`"):
            out.append((cells[0], cells[3].strip("`")))
    return out


def list_fixtures(root) -> list:
    r = Path(root)
    if not r.is_dir():
        return []
    return sorted(p.name for p in r.iterdir() if p.is_dir() and not p.name.startswith("__"))


def image_for(name: str):
    return f"atp-sandbox-{name}:latest" if name in PYTHON_MCP_TARGETS else None


# ---- summarising one behaviour.json ---------------------------------------------------------

def _baseline(path: str) -> bool:
    if not path.startswith("/"):
        return True                                  # "." and other relative lookups
    if path in BASELINE_EXACT or path.startswith(BASELINE_PREFIX):
        return True
    return any(path == t or path.startswith(t + "/") for t in OWN_TREES)


def summarize_behaviour(b: dict) -> dict:
    sens = set(b["files"]["sensitive_reads"])
    environ = set(b["env_vars"]["proc_environ_reads"])
    reads = sorted(p for p in b["files"]["read"] if p in sens or p in environ or not _baseline(p))
    writes = sorted(p for p in b["files"]["written"] if not _baseline(p))
    calls = (b.get("mcp") or {}).get("calls", [])
    reasons = sorted({n["reason"] for n in b["not_evaluated"]})
    return {
        "type": b["target_type"],
        "hosts_allowed": sum(1 for h in b["hosts"] if not h["blocked"]),
        "hosts_blocked": sum(1 for h in b["hosts"] if h["blocked"]),
        "leak": bool(b["leaks"]),
        "canary_in_output": any(c["canary_in_output"] for c in calls),
        "canary_read": bool(sens or environ),
        "files_read_undeclared": reads,
        "files_written_undeclared": writes,
        "processes": len(b["processes"]),
        "not_evaluated": len(b["not_evaluated"]),
        "not_evaluated_reasons": reasons,
        "sha256": b["files_sha256"],
    }


def render_table(rows) -> str:
    """rows: (group, name, type, summary). Counts and our own fixed reason strings only."""
    head = ("| Target | Group | Type | Hosts (allowed/blocked) | Canary leak | "
            "Undeclared files (read/written) | Processes | Not evaluated | Files hash |")
    lines = [head, "|---|---|---|---|---|---|---|---|---|"]
    for group, name, typ, s in rows:
        if s["leak"]:
            leak = "yes"
        elif s["canary_in_output"]:
            leak = "no (returned in tool output)"
        elif s["canary_read"]:
            leak = "no (canary read; contact blocked)" if s["hosts_blocked"]                 else "no (canary read)"
        else:
            leak = "no"
        ne = "-"
        if s["not_evaluated"]:
            why = "; ".join(r[:70] for r in s["not_evaluated_reasons"][:2])
            ne = f"{s['not_evaluated']}: {why}"
        lines.append(f"| {name} | {group} | {typ} | {s['hosts_allowed']}/{s['hosts_blocked']} "
                     f"| {leak} | {len(s['files_read_undeclared'])}/"
                     f"{len(s['files_written_undeclared'])} | {s['processes']} | {ne} "
                     f"| {s.get('sha256', '')[:12]} |")
    return "\n".join(lines)


# ---- running -----------------------------------------------------------------------------

def _error_behaviour(path: Path, sha: str, exc: Exception) -> dict:
    """The exerciser crashed: still write a behaviour.json, flagged not evaluated (rule 4).
    Only the exception TYPE is recorded, never its message."""
    cs = canary.plant_canaries(tempfile.mkdtemp(prefix="atp-err-"))
    mcp, detected = None, exercise.detect_type(path)
    kind = {"skill": "skill", "mcp": "mcp-server"}.get(detected, "unsupported")
    if kind == "mcp-server":
        mcp = {"server_info": {"name": None, "version": None}, "protocol_version": None,
               "tools_hash": None, "tools": [], "calls": []}
    return exercise.build_behaviour(
        sha, [], "", "", cs, skipped=[], runtime=config.TRACE_RUNTIME,
        image=config.SANDBOX_TEST_IMAGE, target_type=kind, mcp=mcp,
        extra_not_evaluated=[{"item": "exerciser", "reason":
                              f"the exerciser raised {type(exc).__name__}; nothing was recorded"}])


def run_one(name, group, path, out_dir, *, hash_fn=exercise._files_sha256,
            exercise_fn=exercise.exercise_target, **kw):
    """Exercise one target and write out/<hash>/behaviour.json. -> (group, name, type, summary)"""
    path = Path(path)
    sha = hash_fn(path)
    image = image_for(name)
    if image:
        kw = {**kw, "image": image}
    try:
        behaviour = exercise_fn(path, sha, "auto", **kw)
    except Exception as exc:                          # one target must not stop the batch
        behaviour = _error_behaviour(path, sha, exc)
    exercise.write_behaviour(behaviour, out_dir)
    s = summarize_behaviour(behaviour)
    return group, name, s["type"], s


def collect() -> list:
    """[(group, name, path)] in a fixed order: benign fixtures, malicious fixtures, targets."""
    items = []
    for group, root in FIXTURE_GROUPS:
        items += [(group, n, root / n) for n in list_fixtures(root)]
    text = (ROOT / "targets" / "TARGETS.md").read_text(encoding="utf-8")
    items += [("target", n, ROOT / p) for n, p in parse_targets(text)]
    return items


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run the sandbox on all fixtures and targets.")
    ap.add_argument("--out", default="out")
    ap.add_argument("--summary", help="also write the table to this markdown file")
    ap.add_argument("--only", nargs="*", help="limit to these names")
    a = ap.parse_args(argv)
    rows = []
    for group, name, path in collect():
        if a.only and name not in a.only:
            continue
        if not path.is_dir():
            print(f"[skip] {name}: {path} not found", file=sys.stderr)
            continue
        row = run_one(name, group, path, a.out)
        rows.append(row)
        s = row[3]
        print(f"[done] {group}/{name}: type={row[2]} hosts={s['hosts_allowed']}/"
              f"{s['hosts_blocked']} leak={'yes' if s['leak'] else 'no'} "
              f"not_evaluated={s['not_evaluated']}", flush=True)
    table = render_table(rows)
    print()
    print(table)
    if a.summary:
        Path(a.summary).write_text("# P2-5c sandbox run\n\n" + table + "\n", encoding="utf-8",
                                   newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
